// Open Network Observatory dashboard. Plain JS, no external dependencies.
// Everything from the network (names, descriptions) is inserted as text, never HTML.
'use strict';

const $ = (s, el = document) => el.querySelector(s);
const view = $('#view');
// The Import CSV button's help (docs/DEVICE_IMPORT.md has the full guide).
const IMPORT_HELP = 'Create or update devices from a CSV (UTF-8, comma separated, header row).\n'
  + 'ip (required): the device\'s address; matched to the device holding it.\n'
  + 'mac, hostname: identify a device at an address ONO has not seen; without either, such a row is skipped.\n'
  + 'label: the name to show (up to 128 characters).\n'
  + 'kind: router, firewall, switch, access_point, server, workstation, printer, phone, iot or unknown; locks the type.\n'
  + 'site: 1-64 characters. tags: separated by spaces, ; or ,, each 1-32 of a-z 0-9 - _ . : (replaces the tags).\n'
  + 'notes: up to 2000 characters. monitored: yes or no.\n'
  + 'Empty cells leave a setting unchanged; other columns are ignored. Use CSV template for an example.';
const KINDS = ['router', 'firewall', 'switch', 'access_point', 'server', 'workstation', 'printer', 'phone', 'iot', 'unknown'];
const KIND_LABEL = { router: 'Router', firewall: 'Firewall', switch: 'Switch', access_point: 'Access point', server: 'Server',
  workstation: 'Workstation', printer: 'Printer', phone: 'Phone', iot: 'IoT', unknown: 'Unknown', external: 'External' };
const KIND_GLYPH = { router: 'R', firewall: 'F', switch: 'S', access_point: 'A', server: '▣', workstation: '▭', printer: 'P', phone: '☏', iot: '•', unknown: '?', external: '☁' };
const PROTO = { 1: 'ICMP', 6: 'TCP', 17: 'UDP', 47: 'GRE', 50: 'ESP', 58: 'ICMPv6', 132: 'SCTP' };
const PORT = { 22: 'ssh', 23: 'telnet', 25: 'smtp', 53: 'dns', 67: 'dhcp', 80: 'http', 110: 'pop3', 123: 'ntp', 137: 'netbios', 143: 'imap',
  161: 'snmp', 389: 'ldap', 443: 'https', 445: 'smb', 514: 'syslog', 587: 'submission', 853: 'dot', 993: 'imaps', 1194: 'openvpn', 1433: 'mssql',
  1883: 'mqtt', 2055: 'netflow', 3306: 'mysql', 3389: 'rdp', 5060: 'sip', 5353: 'mdns', 5432: 'postgres', 5900: 'vnc', 6379: 'redis',
  8006: 'proxmox', 8080: 'http-alt', 8443: 'https-alt', 9100: 'printer', 51820: 'wireguard' };

// ---------- helpers ----------
function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k === 'style' && typeof v === 'object') Object.assign(el.style, v);
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'value') el.value = v;
    else if (k === 'checked') el.checked = !!v;
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const kid of kids.flat(Infinity)) {
    if (kid == null || kid === false) continue;
    el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return el;
}
// Replaces what an element holds, leaving out null and false as h() does: the
// browser's own replaceChildren writes them out as text.
const fill = (el, ...kids) => el.replaceChildren(...kids.flat(Infinity).filter((k) => k != null && k !== false));
const css = (name) => getComputedStyle(document.documentElement).getPropertyValue('--' + name).trim();
const kindColor = (k) => css(k) || css('unknown');
function bytes(n) {
  if (n == null) return '–';
  const u = ['B', 'KB', 'MB', 'GB', 'TB', 'PB']; let i = 0; n = Number(n);
  while (Math.abs(n) >= 1000 && i < u.length - 1) { n /= 1000; i++; }
  return (i ? n.toFixed(n < 10 ? 2 : n < 100 ? 1 : 0) : n) + ' ' + u[i];
}
const bps = (bytesPerS) => bytesPerS == null ? '–' : bytes(bytesPerS * 8).replace('B', 'b') + '/s';
const rate = (bitsPerS) => bitsPerS == null ? '–' : bytes(bitsPerS).replace('B', 'b') + '/s';
const num = (n) => n == null ? '–' : Number(n).toLocaleString();
function ago(ms) {
  if (!ms) return '–';
  const s = Math.max(0, (Date.now() - ms) / 1000);
  if (s < 60) return Math.round(s) + 's ago';
  if (s < 3600) return Math.round(s / 60) + 'm ago';
  if (s < 86400) return Math.round(s / 3600) + 'h ago';
  return Math.round(s / 86400) + 'd ago';
}
const when = (ms) => ms ? new Date(ms).toLocaleString() : '–';
const portName = (p, proto) => p == null || p < 0 ? '–' : (PORT[p] ? `${p} ${PORT[p]}` : String(p)) + (proto != null && proto >= 0 ? '/' + (PROTO[proto] || proto).toString().toLowerCase() : '');
const protoName = (p) => p == null || p < 0 ? '–' : PROTO[p] || String(p);
const kindPill = (k) => h('span', { class: 'pill' }, h('span', { class: 'dot', style: { background: kindColor(k) } }), KIND_LABEL[k] || k);
const statusDot = (s) => h('span', { class: 'dot ' + (s === 'up' ? 'up' : 'down'), title: s });
const empty = (title, ...text) => h('div', { class: 'empty' }, h('b', {}, title), h('div', {}, ...text));

// ---------- API ----------
let token = '';
try { token = localStorage.getItem('ono.token') || ''; } catch (_) { /* storage blocked */ }
async function api(path, opts = {}) {
  const headers = { 'Content-Type': 'application/json', ...(opts.headers || {}) };
  if (token) headers.Authorization = 'Bearer ' + token;
  const res = await fetch('/api/v1' + path, { ...opts, headers });
  if (res.status === 401) { signIn(); throw new Error('sign in required'); }
  const body = res.headers.get('content-type')?.includes('json') ? await res.json() : await res.text();
  if (!res.ok) throw new Error(body?.error || res.statusText);
  return body;
}
let me = null;
async function signIn() {
  let st;
  try { st = await (await fetch('/api/v1/auth/status', { headers: token ? { Authorization: 'Bearer ' + token } : {} })).json(); } catch (_) { return; }
  if (st.authenticated) { me = st; return; }
  if (st.accounts || st.sso || st.directory || st.windows) loginForm(st); else askToken();
}
const SSO_ERRORS = {
  off: 'That sign-in method is not turned on.',
  windows: 'Windows sign-in did not work: this browser may not be allowed to sign in to this address automatically, or this PC is not signed in to the domain. Sign in below instead.',
  ntlm: 'Windows sign-in fell back to NTLM, which this ONO does not accept. Open ONO by its DNS name (not its IP address) on a domain-joined PC.',
  locked: 'Too many failed sign-ins from here; try again in a few minutes.',
  provider: 'The identity provider could not be reached or refused the request. The ONO log has details.',
  expired: 'That sign-in took too long or was already used. Try again.',
  browser: 'The sign-in finished in a different browser session than it started. Try again.',
  token: "The identity provider's answer could not be verified. The ONO log has details.",
  nogroup: 'Your account is not in a group that may use ONO. Ask an administrator.',
  nosite: 'Your account is in no group that gives access to a site. Ask an administrator.',
  noaccount: 'There is no ONO account for you yet. Ask an administrator.',
  disabled: 'Your ONO account is disabled.',
  denied: 'The identity provider did not allow the sign-in.',
  config: 'Single sign-on is not completely set up (client secret). The ONO log has details.',
};
function ssoError() {
  const code = new URLSearchParams(location.search).get('sso');
  if (!code) return '';
  try { history.replaceState(null, '', location.pathname + location.hash); } catch (_) { /* ignore */ }
  return SSO_ERRORS[code] || 'Single sign-on failed. Try again.';
}
function loginForm(st = {}) {
  const m = $('#modal');
  if (!m.hidden) return;
  const user = h('input', { type: 'text', placeholder: st.directory ? 'User name (directory or ONO account)' : 'User name', autocomplete: 'username', style: { width: '100%', marginBottom: '8px' } });
  const pw = h('input', { type: 'password', placeholder: 'Password', autocomplete: 'current-password', style: { width: '100%' } });
  const msg = h('div', { class: 'muted', style: { minHeight: '1.4em', marginTop: '6px' } });
  const go = async () => {
    msg.textContent = 'Signing in…';
    const r = await fetch('/api/v1/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ username: user.value, password: pw.value }) });
    const b = await r.json().catch(() => ({}));
    if (r.ok) { m.hidden = true; token = ''; try { localStorage.removeItem('ono.token'); } catch (_) {} route(); footer(); } else msg.textContent = b.error || r.statusText;
  };
  const failed = ssoError();
  if (failed) { msg.textContent = failed; msg.style.color = 'var(--bad)'; }
  const quick = [st.windows && h('button', { class: 'primary', style: { width: '100%', marginBottom: '8px' }, onclick: () => { location.href = '/api/v1/auth/negotiate'; } }, st.windows.label),
    st.sso && h('button', { class: 'primary', style: { width: '100%', marginBottom: '8px' }, onclick: () => { location.href = '/api/v1/auth/oidc/start'; } }, st.sso.label)].filter(Boolean);
  const sso = quick.length > 0 && h('div', {}, ...quick,
    h('div', { class: 'muted', style: { textAlign: 'center', margin: '4px 0 8px' } }, st.directory ? 'or with your directory or ONO account' : 'or with an ONO account'));
  m.replaceChildren(h('div', { class: 'box' }, h('h2', {}, 'Sign in to ONO'), sso, user, pw, msg,
    h('div', { class: 'row', style: { marginTop: '12px', justifyContent: 'flex-end' } }, h('button', { class: sso ? '' : 'primary', onclick: go }, 'Sign in'))));
  m.hidden = false; if (!sso) user.focus();
  pw.addEventListener('keydown', (e) => e.key === 'Enter' && go());
}
async function signOut() {
  await fetch('/api/v1/auth/logout', { method: 'POST' });
  token = ''; try { localStorage.removeItem('ono.token'); } catch (_) {}
  location.hash = '#/overview'; location.reload();
}

function askToken() {
  const m = $('#modal');
  if (!m.hidden) return;
  const input = h('input', { type: 'password', placeholder: 'API token', style: { width: '100%' } });
  const save = () => { token = input.value.trim(); try { localStorage.setItem('ono.token', token); } catch (_) {} m.hidden = true; route(); };
  m.replaceChildren(h('div', { class: 'box' }, h('h2', {}, 'Token required'),
    h('p', { class: 'muted' }, 'This ONO server requires the token from its configuration ([server] token).'),
    input, h('div', { class: 'row', style: { marginTop: '12px', justifyContent: 'flex-end' } }, h('button', { class: 'primary', onclick: save }, 'Continue'))));
  m.hidden = false; input.focus();
  input.addEventListener('keydown', (e) => e.key === 'Enter' && save());
}

// Fetch a file from the API (with the same credentials) and save it.
async function download(path, fallback) {
  const headers = {};
  if (token) headers.Authorization = 'Bearer ' + token;
  const res = await fetch('/api/v1' + path, { headers });
  if (res.status === 401) { signIn(); throw new Error('sign in required'); }
  if (!res.ok) { let m = res.statusText; try { m = (await res.json()).error || m; } catch (_) { /* not json */ } throw new Error(m); }
  const name = /filename="([^"]+)"/.exec(res.headers.get('content-disposition') || '')?.[1] || fallback;
  const a = h('a', { href: URL.createObjectURL(await res.blob()), download: name });
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 10000);
}
let sitesCache = null;
async function siteList(refresh = false) {
  if (!sitesCache || refresh) sitesCache = await api('/sites');
  return sitesCache;
}
const tagPills = (tags) => (tags || []).map((t) => h('span', { class: 'pill tag' }, '#' + t));
function siteOptions(list, { all = 'All sites', none = 'No site' } = {}) {
  return [h('option', { value: '*' }, all), ...list.sites.filter((x) => x.site).map((x) => h('option', { value: x.site }, `${x.site} (${x.devices})`)),
    list.sites.some((x) => !x.site) && h('option', { value: '' }, none)];
}

// ---------- routing ----------
let timers = [];
let cleanup = [];
function every(ms, fn) { fn(); timers.push(setInterval(fn, ms)); }
const pages = { overview, map, devices, device: deviceDetail, traffic, analysis, events, services, backups, compliance, logs, tools, exporters, collectors, discovery, reports, settings };
function route() {
  timers.forEach(clearInterval); timers = [];
  cleanup.forEach((f) => f()); cleanup = [];
  closeDrawer();
  const [, page = 'overview', arg] = location.hash.split('/');
  const fn = pages[page] || overview;
  document.querySelectorAll('#nav a').forEach((a) => a.classList.toggle('active', a.dataset.page === (page === 'device' ? 'devices' : page)));
  view.className = page === 'map' ? 'full' : '';
  view.replaceChildren();
  $('#title').textContent = { overview: 'Overview', map: 'Network map', devices: 'Devices', device: 'Device', traffic: 'Traffic', analysis: 'Traffic analysis',
    events: 'Events and alerts', services: 'Service checks', backups: 'Configuration backups', compliance: 'Compliance', logs: 'Syslog', tools: 'Tools', exporters: 'NetFlow exporters', collectors: 'Remote collectors', discovery: 'Discovery', reports: 'Reports', settings: 'Settings' }[page] || 'Overview';
  fn(arg).catch((e) => view.replaceChildren(empty('Could not load this page', e.message)));
}
window.addEventListener('hashchange', route);

// ---------- global controls ----------
$('#scan-now').addEventListener('click', async (e) => {
  e.target.disabled = true;
  try { await api('/discovery/run', { method: 'POST', body: '{}' }); toast('Discovery started'); }
  catch (err) { toast(err.message); }
  setTimeout(() => (e.target.disabled = false), 3000);
});
$('#global-search').addEventListener('keydown', (e) => {
  if (e.key === 'Enter') location.hash = '#/devices/?q=' + encodeURIComponent(e.target.value);
});
function toast(text) {
  const b = $('#banner'); b.textContent = text; b.hidden = false;
  clearTimeout(toast.t); toast.t = setTimeout(() => (b.hidden = true), 4000);
}
// Pages and controls a site-limited account cannot use (the API refuses them).
const LIMITED_HIDDEN = ['exporters', 'collectors', 'discovery', 'reports', 'settings'];
function applyLimits() {
  const limited = !!(me && me.sites);
  document.querySelectorAll('#nav a').forEach((a) => { a.hidden = limited && LIMITED_HIDDEN.includes(a.dataset.page); });
  const scan = $('#scan-now'); if (scan) scan.hidden = limited;
}
async function footer() {
  if (!me || me.sites === undefined) { try { me = await api('/auth/me'); } catch (_) { /* signed out */ } }
  applyLimits();
  if (me && me.sites) {
    $('#nav-foot').replaceChildren(
      h('div', {}, `${me.user} (${me.role}) · `, h('a', { href: '#', onclick: (e) => { e.preventDefault(); signOut(); } }, 'Sign out')),
      h('div', { class: 'muted', title: 'This account sees only devices at these sites' }, 'Sites: ' + me.sites.join(' · ')));
    return;
  }
  try {
    const s = await api('/stats');
    const nf = s.netflow;
    const pend = s.restart_pending?.length ? ' · restart to apply: ' + s.restart_pending.join(', ') : '';
    $('#nav-foot').replaceChildren(...[
      me && me.via !== 'open' && h('div', {}, `${me.user} (${me.role}) · `, h('a', { href: '#', onclick: (e) => { e.preventDefault(); signOut(); } }, 'Sign out')),
      h('div', {}, 'v' + s.version),
      h('div', {}, nf.running ? `NetFlow ${nf.listen}` : nf.enabled ? 'NetFlow: not listening' : 'NetFlow off'),
      h('div', {}, s.discovery.running ? `Scanning ${s.discovery.probed}/${s.discovery.total}` : 'Discovery idle'),
      pend && h('div', { style: { color: 'var(--warn)' } }, pend),
      location.protocol === 'http:' && !['127.0.0.1', 'localhost', '[::1]'].includes(location.hostname) &&
        h('div', { style: { color: 'var(--warn)' } }, 'Plain HTTP: the token and data are visible on the network. Enable HTTPS in Settings → Server.')].filter(Boolean));
    $('#scan-now').disabled = s.discovery.running;
    const ev = await api('/events?limit=1&open=true');
    const badge = $('#alert-badge');
    badge.textContent = ev.open_alerts > 99 ? '99+' : ev.open_alerts; badge.hidden = !ev.open_alerts;
    $('#scan-now').textContent = s.discovery.running ? `Scanning… ${s.discovery.probed}/${s.discovery.total}` : 'Scan now';
  } catch (_) { /* shown by pages */ }
}
setInterval(footer, 5000); footer();

// ---------- charts ----------
/// Per-minute series with missing minutes filled as zero, so gaps and short bursts are visible.
function fillMinutes(points, minutes) {
  const step = 60000, end = Math.floor(Date.now() / step) * step, start = end - (minutes - 1) * step;
  const at = new Map(points.map((p) => [p.t, p]));
  const out = [];
  const stride = Math.max(1, Math.ceil(minutes / 720));
  for (let t = start; t <= end; t += step * stride) {
    let acc = { t, bytes: 0, packets: 0, flows: 0 };
    for (let i = 0; i < stride; i++) { const p = at.get(t + i * step); if (p) { acc.bytes += p.bytes; acc.packets += p.packets; acc.flows += p.flows; } }
    out.push(acc);
  }
  return out;
}
function areaChart(canvas, points, opts = {}) {
  // Not laid out yet (just inserted): draw on the next frame instead.
  if (!canvas.clientWidth) { const tries = (opts.tries || 0) + 1; if (tries < 60) requestAnimationFrame(() => areaChart(canvas, points, { ...opts, tries })); return; }
  const { label = (v) => bytes(v), field = 'bytes', color = css('accent'), minutes } = opts;
  if (minutes) points = points.length ? fillMinutes(points, minutes) : [];
  const dpr = window.devicePixelRatio || 1;
  const w = canvas.clientWidth, hgt = canvas.clientHeight;
  canvas.width = w * dpr; canvas.height = hgt * dpr;
  const c = canvas.getContext('2d'); c.scale(dpr, dpr); c.clearRect(0, 0, w, hgt);
  const pad = { l: 64, r: 10, t: 10, b: 24 };
  c.font = '11px system-ui'; c.fillStyle = css('muted'); c.strokeStyle = css('line');
  if (!points.length) { c.fillText('No traffic recorded in this period yet.', pad.l, hgt / 2); return; }
  const xs = points.map((p) => p.t), ys = points.map((p) => p[field]);
  const x0 = Math.min(...xs), x1 = Math.max(...xs, x0 + 60000), ymax = Math.max(...ys, 1) * 1.1;
  const X = (t) => pad.l + (t - x0) / (x1 - x0) * (w - pad.l - pad.r);
  const Y = (v) => hgt - pad.b - v / ymax * (hgt - pad.t - pad.b);
  for (let i = 0; i <= 4; i++) {
    const v = ymax * i / 4, y = Y(v);
    c.beginPath(); c.moveTo(pad.l, y); c.lineTo(w - pad.r, y); c.stroke();
    c.fillText(label(v), 4, y + 4);
  }
  const ticks = Math.min(6, points.length);
  for (let i = 0; i < ticks; i++) {
    const t = x0 + (x1 - x0) * i / Math.max(1, ticks - 1);
    c.fillText(new Date(t).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }), X(t) - 14, hgt - 6);
  }
  c.beginPath(); c.moveTo(X(xs[0]), Y(0));
  points.forEach((p) => c.lineTo(X(p.t), Y(p[field])));
  c.lineTo(X(xs[xs.length - 1]), Y(0)); c.closePath();
  c.fillStyle = color + '33'; c.fill();
  c.beginPath(); points.forEach((p, i) => (i ? c.lineTo : c.moveTo).call(c, X(p.t), Y(p[field])));
  c.strokeStyle = color; c.lineWidth = 2; c.stroke();
}

function topTable(rows, { columns, onclick }) {
  if (!rows.length) return empty('No traffic yet', 'Point a NetFlow v9 exporter at this server (see Exporters).');
  const max = Math.max(...rows.map((r) => r.bytes), 1);
  return h('table', {},
    h('thead', {}, h('tr', {}, columns.map((c) => h('th', { class: c.num ? 'num' : '' }, c.title)), h('th', { class: 'num' }, 'Bytes'), h('th', {}, ''))),
    h('tbody', {}, rows.map((r) => h('tr', { class: onclick ? 'click' : '', onclick: onclick && (() => onclick(r)) },
      columns.map((c) => h('td', { class: (c.num ? 'num ' : '') + (c.mono ? 'mono' : '') }, c.get(r))),
      h('td', { class: 'num' }, bytes(r.bytes)),
      h('td', { style: { width: '22%' } }, h('div', { class: 'bar', style: { width: (r.bytes / max * 100).toFixed(1) + '%' } }))))));
}
const endpoint = (ip, label) => label ? h('span', {}, label, ' ', h('span', { class: 'muted mono' }, ip)) : h('span', { class: 'mono' }, ip || '–');

// ---------- Overview ----------
async function overview() {
  const cards = h('div', { class: 'grid cards' });
  const chart = h('canvas', { class: 'chart' });
  const talkers = h('div'), ports = h('div'), kinds = h('div');
  view.append(cards, h('div', { style: { height: '16px' } }),
    h('div', { class: 'card' }, h('h2', {}, 'Traffic, last hour', h('a', { href: '#/traffic' }, 'Details →')), chart),
    h('div', { style: { height: '16px' } }),
    h('div', { class: 'grid two' },
      h('div', { class: 'card' }, h('h2', {}, 'Top talkers (1h)'), talkers),
      h('div', { class: 'card' }, h('h2', {}, 'Top services (1h)'), ports),
      h('div', { class: 'card' }, h('h2', {}, 'Inventory by type', h('a', { href: '#/devices' }, 'All devices →')), kinds)));
  every(10000, async () => {
    // Site-limited accounts get no collector-wide stats (null).
    const [o, s, series, top, pt] = await Promise.all([api('/overview'), me && me.sites ? null : api('/stats'), api('/traffic/series?minutes=60'),
      api('/traffic/top?by=talkers&minutes=60&limit=8'), api('/traffic/top?by=ports&minutes=60&limit=8')]);
    const stat = (v, l, sub) => h('div', { class: 'card stat' }, h('div', { class: 'v' }, v), h('div', { class: 'l' }, l), sub && h('div', { class: 's' }, sub));
    const nf = s && s.netflow.collector;
    fill(cards,
      h('a', { href: '#/events', class: 'card stat', style: { color: 'inherit', borderColor: o.down.length ? 'var(--bad)' : '' } },
        h('div', { class: 'v', style: { color: o.down.length ? 'var(--bad)' : o.open_alerts ? 'var(--warn)' : '' } }, o.down.length ? `${o.down.length} down` : num(o.open_alerts)),
        h('div', { class: 'l' }, o.down.length ? 'Monitored devices down' : 'Open alerts'),
        o.down.length ? h('div', { class: 's down-list' }, o.down.slice(0, 4).map((d) => h('span', { class: 'pill' }, h('span', { class: 'dot down' }), d.name))) : h('div', { class: 's' }, o.open_alerts ? 'Unacknowledged warnings' : 'All quiet')),
      o.services.total > 0 ? h('a', { href: '#/services', class: 'card stat', style: { color: 'inherit', borderColor: o.services.down ? 'var(--bad)' : '' } },
        h('div', { class: 'v', style: { color: o.services.down ? 'var(--bad)' : '' } }, o.services.down ? `${o.services.down} failing` : `${num(o.services.total)} ok`),
        h('div', { class: 'l' }, 'Service checks'),
        o.services_down.length ? h('div', { class: 's down-list' }, o.services_down.slice(0, 4).map((c) => h('span', { class: 'pill', title: c.detail || '' }, h('span', { class: 'dot down' }), c.name)))
          : h('div', { class: 's' }, o.services.certs_expiring ? `${o.services.certs_expiring} certificate(s) expiring soon` : `${num(o.services.total)} checks passing`)) : '',
      o.config_backups && o.config_backups.total > 0 ? h('a', { href: '#/backups', class: 'card stat', style: { color: 'inherit', borderColor: o.config_backups.failing ? 'var(--bad)' : '' } },
        h('div', { class: 'v', style: { color: o.config_backups.failing ? 'var(--bad)' : '' } }, o.config_backups.failing ? `${o.config_backups.failing} failing` : `${num(o.config_backups.total)} ok`),
        h('div', { class: 'l' }, 'Configuration backups'),
        h('div', { class: 's' }, o.config_backups.changed_24h ? `${o.config_backups.changed_24h} changed in the last 24 h` : 'no changes in the last 24 h')) : '',
      o.compliance && o.compliance.rules > 0 ? h('a', { href: '#/compliance', class: 'card stat', style: { color: 'inherit', borderColor: o.compliance.violations ? 'var(--bad)' : '' } },
        h('div', { class: 'v', style: { color: o.compliance.violations ? 'var(--bad)' : '' } }, o.compliance.violations ? `${num(o.compliance.violations)} violation${o.compliance.violations === 1 ? '' : 's'}` : '✓ compliant'),
        h('div', { class: 'l' }, 'Compliance'),
        h('div', { class: 's' }, o.compliance.violations ? `on ${o.compliance.failing_backups} backup${o.compliance.failing_backups === 1 ? '' : 's'}, ${o.compliance.rules} rules` : `${o.compliance.rules} rules checked`)) : '',
      o.collectors && o.collectors.total > 0 ? h('a', { href: '#/collectors', class: 'card stat', style: { color: 'inherit', borderColor: o.collectors.silent ? 'var(--bad)' : '' } },
        h('div', { class: 'v', style: { color: o.collectors.silent ? 'var(--bad)' : '' } }, o.collectors.silent ? `${o.collectors.silent} silent` : `${num(o.collectors.total)} reporting`),
        h('div', { class: 'l' }, 'Remote collectors'),
        h('div', { class: 's' }, `${num(o.collectors.devices)} devices there${o.collectors.down ? `, ${o.collectors.down} down` : ''}`)) : '',
      stat(num(o.devices), 'Devices', `${num(o.devices_up)} up`),
      stat(num(o.snmp_devices), 'Managed (SNMP)', `${num(o.links)} links mapped`),
      ...(!s ? [stat(o.sites.join(' · '), 'Your sites', 'only devices at these sites are shown')] : [
      stat(bytes(o.bytes_last_hour), 'Traffic, last hour', `${num(o.flows_last_hour)} flows`),
      stat(num(o.exporters), 'Flow exporters', nf ? `${num(nf.datagrams_received)} datagrams · ${num(nf.queue_drops)} dropped` : (s.netflow.error || 'collector off')),
      stat(s.discovery.running ? `${s.discovery.probed}/${s.discovery.total}` : ago(s.discovery.last_finished_ms), 'Discovery', s.discovery.running ? 'scanning ' + s.discovery.phase : (s.discovery.next_run_ms ? 'next ' + new Date(s.discovery.next_run_ms).toLocaleTimeString() : 'on demand'))]));
    areaChart(chart, series, { minutes: 60 });
    talkers.replaceChildren(topTable(top, { columns: [{ title: 'Host', get: (r) => endpoint(r.key, r.label) }], onclick: (r) => r.device_id && (location.hash = '#/device/' + r.device_id) }));
    ports.replaceChildren(topTable(pt, { columns: [{ title: 'Service', get: (r) => portName(r.port, r.protocol) }] }));
    const total = o.kinds.reduce((a, [, n]) => a + n, 0) || 1;
    kinds.replaceChildren(o.kinds.length ? h('table', {}, h('tbody', {}, o.kinds.map(([k, n]) => h('tr', {},
      h('td', {}, kindPill(k)), h('td', { class: 'num' }, num(n)),
      h('td', { style: { width: '50%' } }, h('div', { class: 'bar', style: { width: (n / total * 100) + '%', background: kindColor(k) } }))))))
      : empty('No devices yet', 'Discovery runs automatically a few seconds after start, or press Scan now.'));
  });
}

// ---------- Network map ----------
async function map() {
  const wrap = h('div', { id: 'map-wrap' });
  const canvas = h('canvas', { id: 'map' });
  const search = h('input', { type: 'search', placeholder: 'Highlight…' });
  const hideHosts = h('input', { type: 'checkbox' });
  const showArp = h('input', { type: 'checkbox', checked: true });
  const animate = h('input', { type: 'checkbox', checked: true });
  const rates = h('input', { type: 'checkbox', checked: store.get('ono.map.rates') !== '0', onchange: () => store.set('ono.map.rates', rates.checked ? '1' : '0') });
  const window_ = h('select', {}, [['1', 'Traffic: 1 min'], ['5', '5 min'], ['15', '15 min'], ['60', '1 hour']].map(([v, t]) => h('option', { value: v, selected: v === '5' }, t)));
  const siteF = h('select', { title: 'Show one site', onchange: () => { store.set('ono.map.site', siteF.value); layout.heat = Math.max(layout.heat, .4); userCam = false; } }, h('option', { value: '*' }, 'All sites'));
  const bySite = h('input', { type: 'checkbox', checked: store.get('ono.map.bysite') === '1', onchange: () => { store.set('ono.map.bysite', bySite.checked ? '1' : '0'); layout.heat = Math.max(layout.heat, .6); } });
  const remote = h('input', { type: 'checkbox', checked: store.get('ono.map.remote') !== '0', onchange: () => { store.set('ono.map.remote', remote.checked ? '1' : '0'); load(); } });
  const remoteLabel = h('label', { class: 'pill', hidden: true, title: 'Also show the devices and links that remote collectors report (each collector is its own site)' }, remote, 'Remote collectors');
  collectorsList().then((l) => { remoteLabel.hidden = !l.length; if (l.length && remote.checked) load(); });
  // Sites, then one more choice per remote collector: all of its devices.
  Promise.all([siteList(true), collectorsList()]).then(([l, cs]) => {
    siteF.replaceChildren(...siteOptions(l).filter(Boolean), ...cs.map((c) => h('option', { value: 'remote:' + c.name }, `${c.name} (remote collector)`)));
    const want = store.get('ono.map.site') || '*';
    siteF.value = [...siteF.options].some((o) => o.value === want) ? want : '*';
  }).catch(() => {});
  const hidden = new Set(JSON.parse(store.get('ono.map.hidden') || '[]'));
  const legend = h('div', { class: 'legend' },
    [...KINDS, 'external'].map((k) => h('label', {}, h('input', { type: 'checkbox', checked: !hidden.has(k), onchange: (e) => { e.target.checked ? hidden.delete(k) : hidden.add(k); store.set('ono.map.hidden', JSON.stringify([...hidden])); } }),
      h('span', { class: 'dot', style: { background: kindColor(k) } }), KIND_LABEL[k])),
    h('span', { class: 'muted' }, h('span', { class: 'edge-key' }), ' LLDP/CDP ', h('span', { class: 'edge-key medium' }), ' switch port / VM on its host ', h('span', { class: 'edge-key low' }), ' ARP/via gateway/flow'));
  const tools = h('div', { class: 'map-tools' }, search, window_, siteF,
    h('label', { class: 'pill', title: 'Pull devices of the same site together' }, bySite, 'Group by site'), remoteLabel,
    h('label', { class: 'pill' }, hideHosts, 'Infrastructure only'),
    h('label', { class: 'pill' }, showArp, 'Inferred links'),
    h('label', { class: 'pill' }, animate, 'Animate traffic'),
    h('label', { class: 'pill', title: "Write each link's traffic rate along its line" }, rates, 'Link rates'),
    h('button', { onclick: () => { layout.reset(); } }, 'Re-layout'),
    h('button', { onclick: () => { userCam = false; fit(); } }, 'Fit'),
    h('button', { title: 'Download the current view as PNG', onclick: () => {
      const a = h('a', { href: canvas.toDataURL('image/png'), download: `ono-map-${new Date().toISOString().slice(0, 16).replace(/[:T]/g, '-')}.png` }); a.click();
    } }, 'Export PNG'));
  wrap.append(canvas, tools, legend);
  view.append(wrap);

  const ctx = canvas.getContext('2d');
  let nodes = [], edges = [], byId = new Map(), gatewayId = null;
  let cam = { x: 0, y: 0, k: 1 }, hover = null, dragNode = null, carried = [], panning = null, selected = null, tick = 0, userCam = false;
  // Dropped positions. Those saved up to v0.1.22 (as ono.map.pos) are left out:
  // most are from when a drag moved one device without its branch, and holding
  // on to those spots tangles the layout that follows the network.
  const POSITIONS = 'ono.map.positions';
  const saved = JSON.parse(store.get(POSITIONS) || '{}');
  const infra = new Set(['router', 'firewall', 'switch', 'access_point', 'external']);

  const layout = {
    reset() { nodes.forEach((n) => { n.pinned = false; }); Object.keys(saved).forEach((id) => delete saved[id]); store.set(POSITIONS, '{}'); seedPositions(); this.heat = 1; userCam = false; },
    heat: 1,
  };
  // Each node's neighbours over the given lines. The outside has only
  // traffic lines, so it goes by its busiest one.
  function linksOf(list) {
    const links = new Map(nodes.map((n) => [n, []]));
    const join = (e) => { links.get(e.a).push(e.b); links.get(e.b).push(e.a); };
    const usable = list.filter((e) => e.a && e.b && e.a !== e.b);
    usable.filter((e) => e.kind !== 'flow').forEach(join);
    const flows = usable.filter((e) => e.kind === 'flow').sort((x, y) => y.bytes_per_s - x.bytes_per_s);
    for (const e of flows) if (!links.get(e.a).length || !links.get(e.b).length) join(e);
    return links;
  }
  // What moves with a dragged node: everything that hangs off it. Without the
  // node the map falls into parts; the largest is the rest of the network and
  // stays, the others come along.
  function branchOf(node) {
    const links = linksOf(edges), seen = new Set([node]), parts = [];
    for (const start of links.get(node) || []) {
      if (seen.has(start)) continue;
      const part = [start]; seen.add(start);
      for (const n of part) for (const m of links.get(n)) if (!seen.has(m)) { seen.add(m); part.push(m); }
      parts.push(part);
    }
    return parts.sort((x, y) => y.length - x.length).slice(1).flat();
  }
  // Starting positions that follow the network: a tree from its middle, each
  // branch in its own slice of the circle around its parent. From random
  // positions the forces settle with branches caught across each other.
  // Pinned nodes stay put and carry their branch with them.
  function seedPositions() {
    const links = linksOf(visibleEdges());
    const walk = (root) => {
      const parent = new Map([[root, null]]), order = [root];
      for (const n of order) for (const m of links.get(n)) if (!parent.has(m)) { parent.set(m, n); order.push(m); }
      return { parent, order };
    };
    const placed = new Set();
    let offset = 0;
    for (const start of [...nodes].sort((x, y) => links.get(y).length - links.get(x).length)) {
      if (placed.has(start)) continue;
      // The middle of the longest path keeps the tree shallow.
      const last = walk(start).order.at(-1), across = walk(last);
      const path = [];
      for (let n = across.order.at(-1); n; n = across.parent.get(n)) path.push(n);
      const root = path[path.length >> 1];
      const { parent, order } = walk(root);
      const leaves = new Map(), kids = new Map(order.map((n) => [n, []]));
      for (const n of [...order].reverse()) {
        const c = kids.get(n);
        leaves.set(n, c.length ? c.reduce((sum, m) => sum + leaves.get(m), 0) : 1);
        if (parent.get(n)) kids.get(parent.get(n)).push(n);
      }
      if (!root.pinned) { root.x = offset; root.y = 0; }
      const slice = new Map([[root, [0, 2 * Math.PI]]]);
      for (const n of order) {
        placed.add(n);
        let [from, width] = slice.get(n);
        for (const m of kids.get(n)) {
          const w = width * leaves.get(m) / leaves.get(n);
          slice.set(m, [from, w]);
          if (!m.pinned) {
            const far = kids.get(m).length ? 260 : 110;
            m.x = n.x + Math.cos(from + w / 2) * far; m.y = n.y + Math.sin(from + w / 2) * far;
          }
          from += w;
        }
      }
      offset += 60 + 30 * Math.sqrt(order.length);
    }
  }
  function visible(n) {
    if (hidden.has(n.kind)) return false;
    if (siteF.value.startsWith('remote:')) { if (n.collector !== siteF.value.slice(7)) return false; }
    else if (siteF.value !== '*' && n.kind !== 'external' && (n.site || '') !== siteF.value) return false;
    if (hideHosts.checked && !infra.has(n.kind)) return false;
    return true;
  }
  function visibleEdges() {
    return edges.filter((e) => e.a && e.b && visible(e.a) && visible(e.b) && (showArp.checked || e.confidence !== 'low'));
  }
  async function load() {
    const t = await api('/topology?minutes=' + window_.value + (remote.checked && collectorsCache?.length ? '&remote=true' : ''));
    const old = byId;
    byId = new Map(); gatewayId = t.gateway ?? null;
    nodes = t.nodes.map((n) => {
      const prev = old.get(n.id) || {};
      const p = saved[n.id];
      const node = { ...n, x: prev.x ?? p?.[0] ?? (Math.random() - .5) * 600, y: prev.y ?? p?.[1] ?? (Math.random() - .5) * 600, vx: 0, vy: 0, pinned: prev.pinned ?? !!p };
      byId.set(n.id, node); return node;
    });
    // A refresh in the middle of a drag: carry on with the new node objects.
    if (dragNode) {
      const now = byId.get(dragNode.id);
      if (now) { now.moved = dragNode.moved; now.down = dragNode.down; }
      dragNode = now || null; carried = carried.map((n) => byId.get(n.id)).filter(Boolean);
    }
    edges = t.edges.map((e) => ({ ...e, a: byId.get(e.from), b: byId.get(e.to) }));
    // New nodes start next to an already-placed neighbor instead of at random.
    for (const e of edges) {
      for (const [n, other] of [[e.a, e.b], [e.b, e.a]]) {
        if (n && other && !old.has(n.id) && !saved[n.id] && (old.has(other.id) || infra.has(other.kind)) && e.kind !== 'flow') {
          n.x = other.x + (Math.random() - .5) * 80; n.y = other.y + (Math.random() - .5) * 80;
        }
      }
    }
    for (const n of nodes) n.degree = 0;
    for (const e of edges) { if (e.a) e.a.degree++; if (e.b) e.b.degree++; }
    if (old.size === 0) { seedPositions(); layout.heat = 1; }
    else if (nodes.length !== old.size) layout.heat = Math.max(layout.heat, .5);
    if (!nodes.length) {
      wrap.append(h('div', { class: 'empty', id: 'map-empty', style: { position: 'absolute', top: '40%', width: '100%' } },
        h('b', {}, 'Nothing mapped yet'), h('div', {}, 'Press Scan now. Add SNMP communities in Settings to map switches and routers (LLDP/CDP, port tables).')));
    } else $('#map-empty')?.remove();
  }
  const radius = (n) => n.kind === 'external' ? 22 : infra.has(n.kind) ? 16 + Math.min(8, n.degree) : 9 + Math.min(4, Math.log10(1 + n.bytes_per_s));

  function step() {
    const vs = nodes.filter(visible), es = visibleEdges();
    if (layout.heat < .002 || !vs.length) return;
    const k = layout.heat;
    for (let i = 0; i < vs.length; i++) {
      const a = vs[i];
      for (let j = i + 1; j < vs.length; j++) {
        const b = vs[j];
        let dx = a.x - b.x, dy = a.y - b.y; let d2 = dx * dx + dy * dy || .01;
        if (d2 > 640000) continue;
        const f = 6000 / d2; const d = Math.sqrt(d2);
        dx /= d; dy /= d; a.vx += dx * f; a.vy += dy * f; b.vx -= dx * f; b.vy -= dy * f;
      }
      a.vx -= a.x * .002; a.vy -= a.y * .002; // gentle gravity
    }
    if (bySite.checked) {
      // Each site is pulled toward its own centroid, and the centroids apart.
      const groups = new Map();
      for (const n of vs) { if (!n.site) continue; const g = groups.get(n.site) || { x: 0, y: 0, n: 0, px: 0, py: 0 }; g.x += n.x; g.y += n.y; g.n++; groups.set(n.site, g); }
      const cs = [...groups.values()];
      for (const g of cs) { g.x /= g.n; g.y /= g.n; }
      for (let i = 0; i < cs.length; i++) for (let j = i + 1; j < cs.length; j++) {
        const dx = cs[i].x - cs[j].x, dy = cs[i].y - cs[j].y, d = Math.hypot(dx, dy) || 1;
        if (d > 700) continue;
        const f = (700 - d) * .01;
        cs[i].px += dx / d * f; cs[i].py += dy / d * f; cs[j].px -= dx / d * f; cs[j].py -= dy / d * f;
      }
      for (const n of vs) {
        const g = n.site && groups.get(n.site);
        if (g) { n.vx += (g.x - n.x) * .03 + g.px; n.vy += (g.y - n.y) * .03 + g.py; }
      }
    }
    for (const e of es) {
      const ext = e.kind === 'flow';
      const want = ext ? 320 : e.kind === 'gateway' ? 150 : e.confidence === 'high' ? 190 : e.confidence === 'medium' ? 55 : 90;
      const dx = e.b.x - e.a.x, dy = e.b.y - e.a.y, d = Math.sqrt(dx * dx + dy * dy) || 1;
      const f = (d - want) * (ext ? .002 : e.confidence === 'medium' ? .05 : .02);
      const fx = dx / d * f, fy = dy / d * f;
      e.a.vx += fx; e.a.vy += fy; e.b.vx -= fx; e.b.vy -= fy;
    }
    for (const n of vs) {
      if (n.pinned || n === dragNode) { n.vx = n.vy = 0; continue; }
      n.x += Math.max(-30, Math.min(30, n.vx * k)); n.y += Math.max(-30, Math.min(30, n.vy * k));
      n.vx *= .6; n.vy *= .6;
    }
    layout.heat *= .992;
  }
  function fit() {
    const vs = nodes.filter(visible); if (!vs.length) return;
    const xs = vs.map((n) => n.x), ys = vs.map((n) => n.y);
    const [x0, x1, y0, y1] = [Math.min(...xs), Math.max(...xs), Math.min(...ys), Math.max(...ys)];
    // The room between the controls at the top and the legend at the bottom,
    // or the whole canvas when they leave too little.
    const w = canvas.clientWidth, full = canvas.clientHeight;
    let top = tools.offsetTop + tools.offsetHeight, bottom = legend.offsetTop;
    if (bottom - top < full * .4) { top = 0; bottom = full; }
    cam.k = Math.min(2, Math.max(.15, Math.min(w / (x1 - x0 + 160), (bottom - top) / (y1 - y0 + 100))));
    cam.x = -(x0 + x1) / 2 * cam.k; cam.y = (top + bottom - full) / 2 - (y0 + y1) / 2 * cam.k;
  }
  const toWorld = (px, py) => [(px - canvas.clientWidth / 2 - cam.x) / cam.k, (py - canvas.clientHeight / 2 - cam.y) / cam.k];
  function pick(px, py) {
    const [x, y] = toWorld(px, py);
    let best = null, bd = Infinity;
    for (const n of nodes) {
      if (!visible(n)) continue;
      const d = Math.hypot(n.x - x, n.y - y);
      if (d < radius(n) + 4 && d < bd) { best = n; bd = d; }
    }
    return best;
  }
  function draw() {
    const dpr = window.devicePixelRatio || 1, w = canvas.clientWidth, hh = canvas.clientHeight;
    if (canvas.width !== w * dpr || canvas.height !== hh * dpr) { canvas.width = w * dpr; canvas.height = hh * dpr; }
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, hh);
    ctx.translate(w / 2 + cam.x, hh / 2 + cam.y); ctx.scale(cam.k, cam.k);
    const q = search.value.trim().toLowerCase();
    const match = (n) => q && [n.label, n.ip, n.vendor, n.kind, n.site, ...(n.tags || [])].some((v) => v && String(v).toLowerCase().includes(q));
    const focus = selected || hover;
    const near = new Set();
    const es = visibleEdges();
    if (focus) { near.add(focus); es.forEach((e) => { if (e.a === focus) near.add(e.b); if (e.b === focus) near.add(e.a); }); }
    const maxRate = Math.max(1, ...es.map((e) => e.bytes_per_s));
    const muted = css('muted'), accent = css('accent'), line = css('line'), text = css('text'), panel = css('panel');
    for (const e of es) {
      const dim = focus && !(near.has(e.a) && near.has(e.b));
      ctx.globalAlpha = dim ? .12 : .85;
      ctx.setLineDash(e.confidence === 'high' ? [] : e.confidence === 'medium' ? [7, 5] : [2, 5]);
      ctx.lineWidth = (1.2 + (e.bytes_per_s ? 5 * Math.log1p(e.bytes_per_s) / Math.log1p(maxRate) : 0)) / Math.sqrt(cam.k);
      ctx.strokeStyle = e.bytes_per_s ? accent : (e.confidence === 'low' ? line : muted);
      ctx.beginPath(); ctx.moveTo(e.a.x, e.a.y); ctx.lineTo(e.b.x, e.b.y); ctx.stroke();
      if (animate.checked && e.bytes_per_s > 0 && !dim) {
        ctx.setLineDash([]);
        const n = Math.min(5, 1 + Math.floor(Math.log10(1 + e.bytes_per_s)));
        const speed = .002 + .006 * Math.log1p(e.bytes_per_s) / Math.log1p(maxRate);
        ctx.fillStyle = accent;
        for (let i = 0; i < n; i++) {
          const t = (tick * speed + i / n) % 1;
          ctx.beginPath(); ctx.arc(e.a.x + (e.b.x - e.a.x) * t, e.a.y + (e.b.y - e.a.y) * t, 2.6 / Math.sqrt(cam.k), 0, 7); ctx.fill();
        }
      }
      // The rate is written along the line, on every link with traffic that
      // has room for it (always on the focused device's links).
      if (e.bytes_per_s > 0 && !dim && (rates.checked || focus)) {
        ctx.globalAlpha = 1; ctx.font = `${11 / cam.k}px system-ui`;
        const label = bps(e.bytes_per_s), width = ctx.measureText(label).width * cam.k;
        const [p, q] = e.b.x < e.a.x ? [e.b, e.a] : [e.a, e.b];
        const len = Math.hypot(q.x - p.x, q.y - p.y) * cam.k;
        if (focus || len >= width + (radius(e.a) + radius(e.b)) * cam.k + 12) {
          ctx.save();
          ctx.translate((p.x + q.x) / 2, (p.y + q.y) / 2); ctx.rotate(Math.atan2(q.y - p.y, q.x - p.x));
          ctx.textAlign = 'center'; ctx.textBaseline = 'bottom';
          ctx.lineWidth = 3 / cam.k; ctx.strokeStyle = panel; ctx.strokeText(label, 0, -2 / cam.k);
          ctx.fillStyle = text; ctx.fillText(label, 0, -2 / cam.k);
          ctx.restore();
        }
        ctx.globalAlpha = dim ? .12 : .85;
      }
      if (cam.k > .9 && !dim && (e.from_port || e.to_port) && focus) {
        ctx.globalAlpha = 1; ctx.fillStyle = muted; ctx.font = '10px system-ui';
        const lab = (p, from, to) => p && ctx.fillText(p, from.x + (to.x - from.x) * .22, from.y + (to.y - from.y) * .22 - 4);
        lab(e.from_port, e.a, e.b); lab(e.to_port, e.b, e.a);
      }
    }
    ctx.setLineDash([]);
    for (const n of nodes) {
      if (!visible(n)) continue;
      const r = radius(n), dim = focus && !near.has(n);
      ctx.globalAlpha = dim ? .25 : 1;
      ctx.fillStyle = kindColor(n.kind);
      ctx.beginPath();
      if (n.kind === 'switch') ctx.roundRect(n.x - r, n.y - r * .7, r * 2, r * 1.4, 4);
      else if (n.kind === 'router' || n.kind === 'firewall') { for (let i = 0; i < 6; i++) { const a = Math.PI / 3 * i + Math.PI / 6; ctx.lineTo(n.x + r * Math.cos(a), n.y + r * Math.sin(a)); } ctx.closePath(); }
      else ctx.arc(n.x, n.y, r, 0, 7);
      ctx.fill();
      if (n.status !== 'up') { ctx.strokeStyle = css('bad'); ctx.lineWidth = 2.5; ctx.stroke(); }
      if (n === selected || match(n)) { ctx.strokeStyle = css('warn'); ctx.lineWidth = 3.5; ctx.stroke(); }
      ctx.fillStyle = '#fff'; ctx.font = `bold ${Math.round(r * .9)}px system-ui`; ctx.textAlign = 'center'; ctx.textBaseline = 'middle';
      ctx.fillText(KIND_GLYPH[n.kind] || '?', n.x, n.y + 1);
      // Zoomed out, only what others hang off is named, in readable letters.
      const hub = infra.has(n.kind) || n.degree > 2;
      if (cam.k > .45 || hub || n === focus || match(n)) {
        const size = hub || n === focus || match(n) ? Math.max(12, 10.5 / cam.k) : 12;
        ctx.font = `${n === focus ? 'bold ' : ''}${size}px system-ui`; ctx.textBaseline = 'top';
        const label = n.label.length > 28 ? n.label.slice(0, 27) + '…' : n.label;
        ctx.lineWidth = size / 4; ctx.strokeStyle = panel; ctx.strokeText(label, n.x, n.y + r + 4);
        ctx.fillStyle = text; ctx.fillText(label, n.x, n.y + r + 4);
      }
      ctx.textAlign = 'start'; ctx.textBaseline = 'alphabetic';
    }
    ctx.globalAlpha = 1;
  }
  let raf;
  function frame() {
    tick++;
    for (let i = 0; i < 2; i++) step();
    // Keep the whole network in view until the user pans or zooms.
    if (!userCam && nodes.length && tick % 8 === 0) fit();
    draw();
    raf = requestAnimationFrame(frame);
  }
  const savePositions = () => { const o = {}; nodes.forEach((n) => { if (n.pinned) o[n.id] = [Math.round(n.x), Math.round(n.y)]; }); store.set(POSITIONS, JSON.stringify(o)); };

  canvas.addEventListener('mousedown', (e) => {
    const n = pick(e.offsetX, e.offsetY);
    if (n) { dragNode = n; dragNode.moved = false; dragNode.down = [e.clientX, e.clientY]; } else panning = { x: e.clientX, y: e.clientY, cx: cam.x, cy: cam.y };
    canvas.classList.add('dragging');
  });
  const onMove = (e) => {
    const r = canvas.getBoundingClientRect(), px = e.clientX - r.left, py = e.clientY - r.top;
    if (dragNode) {
      if (!dragNode.moved && Math.hypot(e.clientX - dragNode.down[0], e.clientY - dragNode.down[1]) < 5) return;
      if (!dragNode.moved) { carried = e.shiftKey ? [] : branchOf(dragNode); $('#tooltip').hidden = true; }
      const [x, y] = toWorld(px, py), dx = x - dragNode.x, dy = y - dragNode.y;
      for (const n of carried) { n.x += dx; n.y += dy; }
      dragNode.x = x; dragNode.y = y; dragNode.pinned = true; dragNode.moved = true; userCam = true; layout.heat = Math.max(layout.heat, .08); return;
    }
    if (panning) { cam.x = panning.cx + e.clientX - panning.x; cam.y = panning.cy + e.clientY - panning.y; userCam = true; return; }
    if (e.target !== canvas) return;
    hover = pick(px, py);
    const tip = $('#tooltip');
    if (hover) {
      fill(tip, h('b', {}, hover.label), h('div', {}, KIND_LABEL[hover.kind] || hover.kind, hover.ip ? ' · ' + hover.ip : ''),
        hover.vendor && h('div', { class: 'muted' }, hover.vendor), h('div', {}, 'Traffic: ', bps(hover.bytes_per_s)),
        h('div', { class: 'muted' }, hover.status === 'up' ? 'Seen ' + ago(hover.last_seen) : 'Not seen since ' + when(hover.last_seen)));
      tip.style.left = e.clientX + 14 + 'px'; tip.style.top = e.clientY + 14 + 'px'; tip.hidden = false;
    } else tip.hidden = true;
    canvas.style.cursor = hover ? 'pointer' : '';
  };
  const onUp = () => {
    if (dragNode) { if (!dragNode.moved) select(dragNode); else savePositions(); }
    else if (panning && Math.hypot(cam.x - panning.cx, cam.y - panning.cy) < 3) { selected = null; closeDrawer(); }
    dragNode = null; carried = []; panning = null; canvas.classList.remove('dragging');
  };
  window.addEventListener('mousemove', onMove); window.addEventListener('mouseup', onUp);
  canvas.addEventListener('dblclick', (e) => { const n = pick(e.offsetX, e.offsetY); if (n) { n.pinned = false; layout.heat = .3; savePositions(); } });
  canvas.addEventListener('wheel', (e) => {
    e.preventDefault(); userCam = true;
    const f = Math.exp(-e.deltaY * .0015), r = canvas.getBoundingClientRect();
    const px = e.clientX - r.left - canvas.clientWidth / 2, py = e.clientY - r.top - canvas.clientHeight / 2;
    const k = Math.min(4, Math.max(.08, cam.k * f)); const ratio = k / cam.k;
    cam.x = px - (px - cam.x) * ratio; cam.y = py - (py - cam.y) * ratio; cam.k = k;
  }, { passive: false });
  canvas.addEventListener('mouseleave', () => { $('#tooltip').hidden = true; });
  function select(n) {
    selected = n;
    if (n.collector) { remoteDevice({ ...n, name: n.label }); return; }
    if (n.id < 0) {
      const gw = gatewayId != null && byId.get(gatewayId);
      openDrawer(h('div', {}, h('h2', {}, 'External / unknown'),
        h('p', { class: 'muted' }, 'Traffic to addresses that are not in the inventory (internet, other sites, or hosts not yet discovered).'),
        gw ? h('p', { class: 'muted' }, `Drawn from ${gw.label}, the way out of this network. Devices without a known link hang off it, and their outside traffic is shown on that line.`) : null,
        h('a', { href: '#/traffic' }, 'See conversations →')));
      return;
    }
    showDevice(n.id);
  }
  window_.addEventListener('change', load);
  [hideHosts, showArp].forEach((c) => c.addEventListener('change', () => { layout.heat = Math.max(layout.heat, .3); }));
  cleanup.push(() => { cancelAnimationFrame(raf); window.removeEventListener('mousemove', onMove); window.removeEventListener('mouseup', onUp); $('#tooltip').hidden = true; });
  await load();
  frame();
  timers.push(setInterval(() => load().catch(() => {}), 15000));
}

// ---------- device drawer and detail ----------
function openDrawer(content) {
  const d = $('#drawer');
  d.replaceChildren(h('button', { class: 'close', onclick: closeDrawer }, '✕'), content);
  d.hidden = false;
}
function closeDrawer() { $('#drawer').hidden = true; }
document.addEventListener('keydown', (e) => { if (e.key === 'Escape') { closeDrawer(); $('#modal').hidden = true; } });

function deviceBody(d, { full = false } = {}) {
  const kindSel = h('select', {}, KINDS.map((k) => h('option', { value: k, selected: k === d.kind }, KIND_LABEL[k])));
  const label = h('input', { type: 'text', value: d.label || '', placeholder: d.name });
  const notes = h('textarea', { rows: 2, style: { width: '100%' } }); notes.value = d.notes || '';
  const siteIn = h('input', { type: 'text', value: d.site || '', placeholder: 'Site (e.g. HQ, Branch 2)', list: 'ono-sites' });
  const tagsIn = h('input', { type: 'text', value: (d.tags || []).join(' '), placeholder: 'Tags, separated by spaces' });
  const sites = h('datalist', { id: 'ono-sites' });
  siteList().then((l) => sites.replaceChildren(...l.sites.filter((x) => x.site).map((x) => h('option', { value: x.site })))).catch(() => {});
  const save = async () => {
    try {
      await api('/devices/' + d.id, { method: 'PATCH', body: JSON.stringify({ label: label.value, kind: kindSel.value, notes: notes.value,
        site: siteIn.value.trim(), tags: tagsIn.value.split(/[\s,;]+/).filter(Boolean) }) });
      sitesCache = null; toast('Saved');
    } catch (e) { toast(e.message); }
  };
  const ifaces = d.interfaces || [];
  // A VMware host: port groups and VMs rather than bridges and guests.
  const vmw = (d.guests || []).some((g) => g.platform === 'vmware');
  // Switch columns only when the device reports them.
  const hasVlan = ifaces.some((i) => i.vlan != null || i.trunk), hasPoe = ifaces.some((i) => i.poe), hasErr = ifaces.some((i) => i.in_errors != null || i.out_errors != null);
  const errCell = (i) => { const n = (i.in_errors || 0) + (i.out_errors || 0); const r = i.errors_per_min; return h('td', { class: 'num', style: r > 0 ? { color: 'var(--bad)' } : {}, title: `in ${num(i.in_errors || 0)} · out ${num(i.out_errors || 0)} since the counters started` }, r > 0 ? `${r < 10 ? r.toFixed(1) : Math.round(r)}/min` : num(n)); };
  const vlanCell = (i) => h('td', {}, i.trunk ? h('span', { title: 'Trunk; native VLAN shown' }, 'trunk', i.vlan ? h('span', { class: 'muted' }, ' · ' + i.vlan) : '') : (i.vlan ?? ''));
  const poeCell = (i) => h('td', { style: i.poe === 'fault' ? { color: 'var(--bad)' } : {} }, i.poe ? ({ on: '⚡ on', off: 'off', searching: 'searching', fault: 'fault', test: 'test', other: 'other' })[i.poe] || i.poe : '');
  function removeButton() {
    return h('button', { class: 'danger', title: 'Remove this device from ONO. If it is still on the network, the next discovery run finds it again, from scratch.', onclick: async () => {
      if (!confirm(`Remove ${d.name}? If it is still on the network, the next discovery run finds it again.`)) return;
      try { await api('/devices/' + d.id, { method: 'DELETE' }); closeDrawer(); toast(`Removed ${d.name}`); if (full) location.hash = '#/devices'; }
      catch (e) { toast('Remove failed: ' + e.message); }
    } }, 'Remove');
  }
  return h('div', {},
    h('div', { class: 'row' }, h('h2', { style: { flex: '1' } }, statusDot(d.status), ' ', d.name), removeButton()),
    h('div', { class: 'row' }, kindPill(d.kind), d.vendor && h('span', { class: 'pill' }, d.vendor), d.snmp && h('span', { class: 'pill' }, 'SNMP'),
      d.site && h('span', { class: 'pill' }, '⌂ ' + d.site), tagPills(d.tags),
      !full && h('a', { href: '#/device/' + d.id }, 'Open full page →')),
    h('dl', {},
      h('dt', {}, 'Address'), h('dd', { class: 'mono' }, (d.addresses || []).map((a) => a.ip).join(', ') || d.ip || '–'),
      h('dt', {}, 'MAC'), h('dd', { class: 'mono' }, (d.macs || []).slice(0, 4).join(', ') || d.mac || '–'),
      d.hostname && [h('dt', {}, 'Name'), h('dd', {}, d.hostname)],
      d.model && [h('dt', {}, 'Model'), h('dd', {}, d.model)],
      d.serial && [h('dt', {}, 'Serial number'), h('dd', { class: 'mono' }, d.serial)],
      d.os && [h('dt', {}, 'OS'), h('dd', {}, d.os)],
      d.sys_name && [h('dt', {}, 'System name'), h('dd', {}, d.sys_name)],
      d.sys_descr && [h('dt', {}, 'Description'), h('dd', {}, d.sys_descr)],
      d.location && [h('dt', {}, 'Location'), h('dd', {}, d.location)],
      d.uptime_s != null && [h('dt', {}, 'Uptime'), h('dd', {}, (d.uptime_s / 86400).toFixed(1) + ' days')],
      h('dt', {}, 'Open ports'), h('dd', {}, d.open_ports?.length ? d.open_ports.map((p) => portName(p)).join(', ') : '–'),
      h('dt', {}, 'Traffic (1h)'), h('dd', {}, d.traffic_last_hour ? `${bytes(d.traffic_last_hour.bytes)} · ${num(d.traffic_last_hour.flows)} flows` : '–'),
      h('dt', {}, 'First seen'), h('dd', {}, when(d.first_seen)),
      h('dt', {}, 'Last seen'), h('dd', {}, when(d.last_seen))),
    d.guest && [h('h3', {}, d.guest.guest_type === 'container' ? 'Container' : 'Virtual machine'), h('dl', {},
      h('dt', {}, 'Host'), h('dd', {}, d.guest.host_device_id ? h('a', { href: '#', onclick: (e) => { e.preventDefault(); showDevice(d.guest.host_device_id); } }, d.guest.host_name || d.guest.node) : d.guest.node,
        d.guest.cluster ? h('span', { class: 'muted' }, ' · cluster ' + d.guest.cluster) : ''),
      h('dt', {}, d.guest.platform === 'vmware' ? 'VMware ID' : 'Proxmox ID'), h('dd', {}, String(d.guest.guest_id), d.guest.name ? h('span', { class: 'muted' }, ' · ' + d.guest.name) : ''),
      h('dt', {}, 'State'), h('dd', {}, d.guest.running ? 'running' : 'stopped', h('span', { class: 'muted' }, ' · read ' + when(d.guest.last_seen)))),
      h('table', {}, h('thead', {}, h('tr', {}, h('th', {}, 'NIC'), h('th', {}, 'MAC'), h('th', {}, d.guest.platform === 'vmware' ? 'Port group' : 'Bridge'), h('th', {}, 'Host ports'), h('th', {}, 'VLAN'))),
        h('tbody', {}, d.guest.nics.map((n) => h('tr', {}, h('td', {}, n.nic), h('td', { class: 'mono' }, n.mac), h('td', {}, n.bridge || '–'),
          h('td', {}, n.uplinks.length ? n.uplinks.join(', ') : h('span', { class: 'muted' }, 'none (guests only)')), h('td', {}, n.vlan ?? '–')))))],
    d.bridges?.length > 0 && [h('h3', {}, `${vmw ? 'Port groups' : 'Bridges'} (${d.bridges.length})`), h('table', {}, h('thead', {}, h('tr', {}, h('th', {}, vmw ? 'Port group' : 'Bridge'), h('th', {}, vmw ? 'NICs' : 'Ports'), h('th', {}, 'Address'), h('th', { class: 'num' }, vmw ? 'VMs' : 'Guests'))),
      h('tbody', {}, d.bridges.map((b) => h('tr', {}, h('td', {}, b.bridge, b.vlan_aware ? h('span', { class: 'muted' }, vmw ? ' · trunk' : ' · VLAN-aware') : ''),
        h('td', {}, b.ports.length ? b.ports.join(', ') : h('span', { class: 'muted' }, 'none (guests only)')), h('td', { class: 'mono' }, b.addresses.join(', ') || '–'),
        h('td', { class: 'num' }, num((d.guests || []).filter((g) => g.bridges.includes(b.bridge)).length))))))],
    d.guests?.length > 0 && [h('h3', {}, `${vmw ? 'Virtual machines' : 'Guests'} (${d.guests.length})`), h('table', {}, h('tbody', {}, d.guests.map((g) => h('tr', { class: 'click', onclick: () => showDevice(g.device_id) },
      h('td', { class: 'num' }, String(g.guest_id)), h('td', {}, g.name), h('td', { class: 'muted' }, g.guest_type === 'container' ? 'container' : 'VM'),
      h('td', {}, g.running ? statusDot('up') : statusDot('down'), ' ', g.running ? 'running' : 'stopped'), h('td', { class: 'muted' }, g.bridges.join(', '))))))],
    d.neighbors?.length > 0 && [h('h3', {}, 'Connections'), h('table', {}, h('tbody', {}, d.neighbors.map((n) => h('tr', { class: 'click', onclick: () => showDevice(n.device_id) },
      h('td', {}, n.local_port || '–'), h('td', {}, kindPill(n.kind)), h('td', {}, n.name, n.remote_port ? h('span', { class: 'muted' }, ' · ' + n.remote_port) : ''),
      h('td', { class: 'muted' }, n.link)))))],
    d.top_peers?.length > 0 && [h('h3', {}, 'Talks most with (1h)'), topTable(d.top_peers, { columns: [{ title: 'Peer', get: (r) => endpoint(r.key, r.label) }], onclick: (r) => r.device_id && showDevice(r.device_id) })],
    ifaces.length > 0 && [h('h3', {}, `Interfaces (${ifaces.length})`), h('table', {}, h('thead', {}, h('tr', {}, h('th', {}, 'Name'), h('th', {}, ''), h('th', { class: 'num' }, 'Speed'), h('th', { class: 'num' }, 'In'), h('th', { class: 'num' }, 'Out'),
        hasVlan && h('th', {}, 'VLAN'), hasPoe && h('th', {}, 'PoE'), hasErr && h('th', { class: 'num' }, 'Errors'))),
      h('tbody', {}, ifaces.slice(0, full ? 1000 : 40).map((i) => h('tr', {}, h('td', {}, i.name || i.descr, i.alias ? h('div', { class: 'muted' }, i.alias) : ''),
        h('td', { title: i.admin_up === false ? 'shut down' : '' }, i.admin_up === false ? h('span', { class: 'muted' }, 'off') : i.oper_up == null ? '' : statusDot(i.oper_up ? 'up' : 'down')), h('td', { class: 'num' }, i.speed_bps ? rate(i.speed_bps) : '–'),
        h('td', { class: 'num' }, rate(i.in_bps)), h('td', { class: 'num' }, rate(i.out_bps)),
        hasVlan && vlanCell(i), hasPoe && poeCell(i), hasErr && errCell(i)))))],
    h('h3', {}, 'Monitoring'), monitorBox(d),
    h('h3', {}, 'Service checks'), deviceChecks(d),
    h('h3', {}, 'Configuration backups'), deviceBackups(d),
    h('h3', {}, 'Compliance'), deviceCompliance(d),
    h('h3', {}, 'Recent logs'), deviceLogs(d),
    h('h3', {}, 'Tools'), deviceTools(d),
    h('h3', {}, 'Edit'),
    h('div', { class: 'grid', style: { gap: '8px' } }, label, kindSel, siteIn, sites, tagsIn, notes,
      h('div', { class: 'row' }, h('button', { class: 'primary', onclick: save }, 'Save'), h('span', { class: 'muted' }, 'Setting the type stops automatic reclassification.'),
        h('span', { class: 'spacer' }),
        removeButton())));
}
async function showDevice(id) {
  const d = await api('/devices/' + id);
  openDrawer(deviceBody(d));
}
// Remote collectors, for pages that merge their data in ([] for accounts
// limited to sites, which do not see collectors).
let collectorsCache = null;
async function collectorsList() {
  if (me && me.sites) return (collectorsCache = []);
  try { collectorsCache = (await api('/federation/collectors')).collectors; } catch (_) { collectorsCache = []; }
  return collectorsCache;
}
function dashboardLink(c, text) {
  return c && c.dashboard_url ? h('a', { href: c.dashboard_url, target: '_blank', rel: 'noopener noreferrer', title: 'This collector\'s own dashboard' }, text || 'Open ↗') : '';
}
// A device a remote collector reported: read-only, edited on the collector.
function remoteDevice(d) {
  const c = (collectorsCache || []).find((x) => x.id === d.collector_id);
  const row = (k, v) => v != null && v !== '' && h('tr', {}, h('th', { style: { textAlign: 'left', paddingRight: '12px' } }, k), h('td', {}, v));
  openDrawer(h('div', {},
    h('h2', {}, statusDot(d.status), ' ', d.name),
    h('p', { class: 'muted' }, `Reported by the remote collector ${d.collector}`, c && c.last_seen_ms ? `, last report ${ago(c.last_seen_ms)}` : '', '. Edit it on that collector.'),
    h('table', {}, h('tbody', {}, [
      row('Type', KIND_LABEL[d.kind] || d.kind), row('Address', d.ip && h('span', { class: 'mono' }, d.ip)), row('MAC', d.mac && h('span', { class: 'mono' }, d.mac)),
      row('Vendor', d.vendor), row('Site', d.site), row('Tags', (d.tags || []).length ? tagPills(d.tags) : ''), row('SNMP', d.snmp ? 'yes' : ''),
      row('Status', d.status), row('Last seen', d.last_seen ? ago(d.last_seen) : ''), row('Collector', d.collector)].filter(Boolean))),
    h('div', { class: 'row', style: { marginTop: '12px' } }, dashboardLink(c, `Open ${d.collector}'s dashboard ↗`),
      h('a', { href: '#/collectors' }, 'Collectors →'))));
}
async function deviceDetail(id) {
  const d = await api('/devices/' + id);
  $('#title').textContent = d.name;
  const chart = h('canvas', { class: 'chart' });
  view.append(h('div', { class: 'grid two' }, h('div', { class: 'card' }, deviceBody(d, { full: true })),
    h('div', { class: 'card' }, h('h2', {}, 'Traffic, last 24 hours'), chart)));
  areaChart(chart, await api(`/traffic/series?minutes=1440&device=${id}`), { minutes: 1440 });
}

// ---------- Devices ----------
async function devices() {
  const params = new URLSearchParams(location.hash.split('?')[1] || '');
  const q = h('input', { type: 'search', placeholder: 'Filter by name, IP, MAC, vendor, type, site, tag…', value: params.get('q') || '', style: { width: '320px' } });
  const kindF = h('select', {}, h('option', { value: '' }, 'All types'), KINDS.map((k) => h('option', { value: k }, KIND_LABEL[k])));
  const statusF = h('select', {}, h('option', { value: '' }, 'Any status'), h('option', { value: 'up' }, 'Up'), h('option', { value: 'down' }, 'Not seen recently'),
    h('option', { value: 'undiscovered', title: 'No MAC, no name and no SNMP: added by hand or by an import, and never found by discovery' }, 'Not discovered'));
  const siteF = h('select', {}, h('option', { value: '*' }, 'All sites'));
  const tagF = h('select', {}, h('option', { value: '' }, 'Any tag'));
  // Where: this ONO, everywhere, or one remote collector.
  const whereF = h('select', { hidden: true, title: 'Devices of this ONO, of remote collectors, or both', onchange: () => { store.set('ono.devices.where', whereF.value); load(); } });
  const fileIn = h('input', { type: 'file', accept: '.csv,text/csv', style: { display: 'none' }, onchange: importCsv });
  const body = h('div'), bulkBar = h('div', { class: 'bulk', hidden: true }), hint = h('div');
  const picked = new Set();
  let sortKey = 'kind', dir = 1, rows = [];
  view.append(h('div', { class: 'card' }, h('div', { class: 'row', style: { marginBottom: '12px' } }, q, whereF, kindF, statusF, siteF, tagF, h('span', { class: 'spacer' }),
    h('button', { onclick: () => download('/devices?format=csv&' + filterQuery(), 'ono-devices.csv').catch((e) => toast(e.message)), title: 'Download the devices matching the search, site and tag filters' }, 'Export CSV'),
    h('button', { onclick: csvTemplate, title: 'Download a CSV with the columns Import CSV reads and two example rows' }, 'CSV template'),
    h('button', { onclick: () => fileIn.click(), title: IMPORT_HELP }, 'Import CSV'), fileIn),
    bulkBar, hint, body));
  async function loadSites() {
    const l = await siteList(true);
    const [sv, tv] = [siteF.value, tagF.value];
    siteF.replaceChildren(...siteOptions(l).filter(Boolean)); siteF.value = [...siteF.options].some((o) => o.value === sv) ? sv : '*';
    tagF.replaceChildren(h('option', { value: '' }, 'Any tag'), ...l.tags.map((t) => h('option', { value: t.tag }, `#${t.tag} (${t.devices})`))); tagF.value = [...tagF.options].some((o) => o.value === tv) ? tv : '';
  }
  const filterQuery = () => new URLSearchParams({ q: q.value, ...(siteF.value !== '*' && { site: siteF.value }), ...(tagF.value && { tag: tagF.value }) }).toString();
  const order = (d) => ({ kind: KINDS.indexOf(d.kind), name: d.name.toLowerCase(), ip: ipKey(d.ip), mac: d.mac || '', vendor: d.vendor || '', site: (d.site || '~').toLowerCase(), collector: (d.collector || '').toLowerCase(), last_seen: -d.last_seen }[sortKey]);
  const shown = () => rows.filter((d) => (!kindF.value || d.kind === kindF.value) && (!statusF.value || (statusF.value === 'undiscovered' ? !d.collector && !d.mac && !d.hostname && !d.sys_name && !d.snmp : d.status === statusF.value)));
  function renderBulk() {
    bulkBar.hidden = picked.size === 0;
    if (!picked.size) return;
    const siteIn = h('input', { type: 'text', placeholder: 'Site', list: 'ono-bulk-sites', style: { width: '140px' } });
    const tagIn = h('input', { type: 'text', placeholder: 'tag', style: { width: '110px' } });
    const kindSel = h('select', {}, h('option', { value: '' }, 'Set type…'), KINDS.map((k) => h('option', { value: k }, KIND_LABEL[k])));
    const monSel = h('select', {}, [['', 'Monitoring…'], ['true', 'Monitor'], ['false', 'Do not monitor'], ['auto', 'Monitor: automatic']].map(([v, t]) => h('option', { value: v }, t)));
    const muteSel = h('select', {}, [['', 'Alerts…'], ['60', 'Mute 1 hour'], ['1440', 'Mute 24 hours'], ['10080', 'Mute 7 days'], ['0', 'Unmute']].map(([v, t]) => h('option', { value: v }, t)));
    const apply = async (change, what) => {
      try { const r = await api('/devices/bulk', { method: 'POST', body: JSON.stringify({ ids: [...picked], ...change }) }); toast(`${what}: ${r.updated} devices`); await loadSites(); await load(); }
      catch (e) { toast(e.message); }
    };
    bulkBar.replaceChildren(h('b', {}, `${picked.size} selected`),
      siteIn, h('datalist', { id: 'ono-bulk-sites' }, (sitesCache?.sites || []).filter((x) => x.site).map((x) => h('option', { value: x.site }))),
      h('button', { onclick: () => apply({ site: siteIn.value.trim() || null }, siteIn.value.trim() ? 'Site set' : 'Site cleared') }, 'Set site'),
      tagIn, h('button', { onclick: () => tagIn.value.trim() && apply({ add_tags: tagIn.value.split(/[\s,;]+/).filter(Boolean) }, 'Tagged') }, 'Add tag'),
      h('button', { onclick: () => tagIn.value.trim() && apply({ remove_tags: tagIn.value.split(/[\s,;]+/).filter(Boolean) }, 'Untagged') }, 'Remove tag'),
      kindSel, monSel, muteSel,
      h('button', { class: 'primary', onclick: () => {
        const change = {};
        if (kindSel.value) change.kind = kindSel.value;
        if (monSel.value) change.monitored = monSel.value === 'auto' ? 'auto' : monSel.value === 'true';
        if (muteSel.value) change.mute_minutes = Number(muteSel.value);
        if (Object.keys(change).length) apply(change, 'Updated'); else toast('Choose a type, monitoring or alert setting first');
      } }, 'Apply'),
      h('span', { class: 'spacer' }),
      h('button', { class: 'danger', title: 'Remove the selected devices from ONO; the ones still on the network come back at the next discovery run', onclick: async () => {
        if (!confirm(`Remove ${picked.size} devices? The ones still on the network come back, from scratch, at the next discovery run.`)) return;
        try { const r = await api('/devices/delete', { method: 'POST', body: JSON.stringify({ ids: [...picked] }) }); picked.clear(); toast(`Removed ${r.deleted} devices`); await loadSites(); await load(); }
        catch (e) { toast('Remove failed: ' + e.message); }
      } }, 'Remove'),
      h('button', { onclick: () => { picked.clear(); render(); } }, 'Clear selection'));
  }
  function render() {
    const f = shown();
    f.sort((a, b) => (order(a) < order(b) ? -1 : order(a) > order(b) ? 1 : ipKey(a.ip) < ipKey(b.ip) ? -1 : 1) * dir);
    const th = (k, t) => h('th', { class: 'sort', onclick: () => { dir = sortKey === k ? -dir : 1; sortKey = k; render(); } }, t, sortKey === k ? (dir > 0 ? ' ▲' : ' ▼') : '');
    const mine = f.filter((d) => !d.collector);
    const all = h('input', { type: 'checkbox', title: 'Select all shown', checked: mine.length > 0 && mine.every((d) => picked.has(d.id)),
      onchange: (e) => { mine.forEach((d) => (e.target.checked ? picked.add(d.id) : picked.delete(d.id))); render(); } });
    const merged = whereF.value !== 'local';
    body.replaceChildren(f.length ? h('table', {},
      h('thead', {}, h('tr', {}, h('th', {}, all), h('th', {}, ''), th('name', 'Name'), th('kind', 'Type'), th('ip', 'Address'), th('mac', 'MAC'), th('vendor', 'Vendor'), th('site', 'Site'), merged && th('collector', 'Where'), h('th', {}, 'Services'), th('last_seen', 'Last seen'))),
      h('tbody', {}, f.map((d) => h('tr', { class: 'click' + (picked.has(d.id) ? ' picked' : ''), onclick: () => (d.collector ? remoteDevice(d) : showDevice(d.id)) },
        h('td', { onclick: (e) => e.stopPropagation() }, d.collector ? '' : h('input', { type: 'checkbox', checked: picked.has(d.id), onchange: (e) => { e.target.checked ? picked.add(d.id) : picked.delete(d.id); render(); } })),
        h('td', {}, statusDot(d.status)), h('td', {}, d.name, d.snmp ? h('span', { class: 'pill', style: { marginLeft: '6px' } }, 'SNMP') : '', ' ', tagPills(d.tags)), h('td', {}, kindPill(d.kind)),
        h('td', { class: 'mono' }, d.ip || '–'), h('td', { class: 'mono' }, d.mac || '–'), h('td', {}, d.vendor || ''), h('td', {}, d.site || ''),
        merged && h('td', {}, d.collector ? h('span', { class: 'pill tag', title: 'Reported by this remote collector' }, d.collector) : h('span', { class: 'muted' }, 'This ONO')),
        h('td', { class: 'muted' }, (d.open_ports || []).slice(0, 6).map((p) => PORT[p] || p).join(', ')), h('td', { class: 'muted' }, ago(d.last_seen))))))
      : empty('No matching devices', rows.length ? 'Try a different filter.' : 'Press Scan now to discover your network, or import a CSV.'));
    body.prepend(h('div', { class: 'muted', style: { marginBottom: '6px' } }, `${f.length} of ${rows.length} devices`));
    renderBulk();
  }
  function csvTemplate() {
    const text = 'ip,label,kind,site,tags,notes,monitored,mac,hostname\r\n'
      + '192.168.1.10,NAS,server,,storage backup,"Rack 1, shelf 2",yes,,nas.example.net\r\n'
      + '192.168.1.20,Lounge camera,iot,,camera,,no,a4:2b:b0:12:34:56,\r\n';
    const a = h('a', { href: URL.createObjectURL(new Blob([text], { type: 'text/csv' })), download: 'ono-devices-template.csv' });
    document.body.append(a); a.click(); a.remove();
  }
  async function importCsv() {
    const file = fileIn.files[0]; fileIn.value = '';
    if (!file) return;
    try {
      const text = await file.text();
      const r = await api('/devices/import', { method: 'POST', headers: { 'Content-Type': 'text/csv' }, body: text });
      toast(`Imported: ${r.created} new, ${r.updated} updated` + (r.skipped ? `, ${r.skipped} skipped (address not seen, no MAC or hostname)` : '')); await loadSites(); await load();
    } catch (e) { toast('Import failed: ' + e.message); }
  }
  let t;
  // Remote devices matching the search; the site and tag filters apply to
  // them here, by name.
  const remoteRows = async (collector) => {
    const list = await api(`/federation/devices?${collector ? 'collector=' + collector + '&' : ''}q=${encodeURIComponent(q.value.trim())}`);
    return list.map((d) => ({ ...d, id: `r${d.collector_id}:${d.id}`, open_ports: [] }))
      .filter((d) => (siteF.value === '*' || (d.site || '').toLowerCase() === siteF.value.toLowerCase()) && (!tagF.value || (d.tags || []).includes(tagF.value)));
  };
  const load = async () => {
    const where = whereF.hidden ? 'local' : whereF.value;
    const local = where === 'local' || where === 'all' ? await api('/devices?limit=5000&' + filterQuery()) : [];
    const remote = where === 'local' ? [] : await remoteRows(where === 'all' ? '' : where).catch(() => []);
    rows = [...local, ...remote];
    const ids = new Set(rows.map((d) => d.id)); [...picked].forEach((id) => ids.has(id) || picked.delete(id));
    render();
    // Searching this ONO only: say when collectors have matches.
    hint.replaceChildren();
    if (where === 'local' && !whereF.hidden && q.value.trim()) {
      const n = (await remoteRows('').catch(() => [])).length;
      if (n) hint.replaceChildren(h('div', { class: 'muted', style: { marginBottom: '6px' } }, `${n} more at remote collectors · `,
        h('a', { href: '#', onclick: (e) => { e.preventDefault(); whereF.value = 'all'; store.set('ono.devices.where', 'all'); load(); } }, 'Show everywhere')));
    }
  };
  const cs = await collectorsList();
  if (cs.length) {
    whereF.replaceChildren(h('option', { value: 'local' }, 'This ONO'), h('option', { value: 'all' }, 'Everywhere'),
      ...cs.map((c) => h('option', { value: String(c.id) }, `At ${c.name}`)));
    const want = params.get('where') || store.get('ono.devices.where') || 'local';
    whereF.value = [...whereF.options].some((o) => o.value === want) ? want : 'local';
    whereF.hidden = false;
  }
  q.addEventListener('input', () => { clearTimeout(t); t = setTimeout(load, 250); });
  [kindF, statusF].forEach((x) => x.addEventListener('change', render));
  [siteF, tagF].forEach((x) => x.addEventListener('change', load));
  await loadSites().catch(() => {});
  if (params.get('site') != null && [...siteF.options].some((o) => o.value === params.get('site'))) siteF.value = params.get('site');
  if (params.get('tag')) tagF.value = params.get('tag');
  every(20000, load);
}
function ipKey(ip) {
  if (!ip) return 'z';
  return ip.includes('.') ? ip.split('.').map((x) => x.padStart(3, '0')).join('.') : 'y' + ip;
}

// ---------- Traffic ----------
async function traffic() {
  const minutes = h('select', {}, [['15', 'Last 15 min'], ['60', 'Last hour'], ['360', 'Last 6 hours'], ['1440', 'Last 24 hours'], ['10080', 'Last 7 days']].map(([v, t]) => h('option', { value: v, selected: v === '60' }, t)));
  const chart = h('canvas', { class: 'chart' });
  const tabs = ['conversations', 'talkers', 'ports', 'protocols', 'exporters'];
  let tab = 'conversations';
  const tabBar = h('div', { class: 'tabs' });
  const tableBox = h('div');
  const flowIp = h('input', { type: 'search', placeholder: 'IP filter' }), flowPort = h('input', { type: 'number', placeholder: 'Port', style: { width: '90px' } });
  const flowsBox = h('div');
  // Source: this ONO, every site together, or one remote collector.
  const sourceF = h('select', { hidden: true, title: 'Whose traffic', onchange: () => { store.set('ono.traffic.source', sourceF.value); bar(); loadAll(); } });
  const note = h('span', { class: 'muted' });
  const topCard = h('div', { class: 'card' }, tabBar, tableBox), flowsTitle = h('span', {}, 'Recent flow records');
  // A collector's flows are searched on demand (each search asks it once).
  const searchBtn = h('button', { hidden: true, title: 'Ask the collector for its flow records', onclick: () => loadFlows(true) }, 'Search');
  const flowsCard = h('div', { class: 'card' }, h('h2', {}, flowsTitle, h('span', { class: 'row' }, flowIp, flowPort, searchBtn)), flowsBox);
  let flowsShownFor = null;
  const bySource = h('div', { class: 'card', hidden: true });
  view.append(h('div', { class: 'row', style: { marginBottom: '12px' } }, minutes, sourceF, note),
    h('div', { class: 'card' }, h('h2', {}, 'Throughput'), chart), h('div', { style: { height: '16px' } }),
    bySource, topCard, h('div', { style: { height: '16px' } }), flowsCard);
  const src = () => (sourceF.hidden ? 'local' : sourceF.value);
  const remoteSrc = () => src() !== 'local' && src() !== 'all';
  const colsFor = {
    conversations: [{ title: 'Source', get: (r) => endpoint(r.key, r.label) }, { title: 'Destination', get: (r) => endpoint(r.peer, r.peer_label) }, { title: 'Service', get: (r) => portName(r.port, r.protocol) }, { title: 'Flows', num: true, get: (r) => num(r.flows) }],
    talkers: [{ title: 'Host', get: (r) => endpoint(r.key, r.label) }, { title: 'Flows', num: true, get: (r) => num(r.flows) }, { title: 'Packets', num: true, get: (r) => num(r.packets) }],
    ports: [{ title: 'Service', get: (r) => portName(r.port, r.protocol) }, { title: 'Flows', num: true, get: (r) => num(r.flows) }],
    protocols: [{ title: 'Protocol', get: (r) => protoName(r.protocol) }, { title: 'Flows', num: true, get: (r) => num(r.flows) }, { title: 'Packets', num: true, get: (r) => num(r.packets) }],
    exporters: [{ title: 'Exporter', get: (r) => endpoint(r.key, r.label) }, { title: 'Flows', num: true, get: (r) => num(r.flows) }],
  };
  function bar() {
    const list = remoteSrc() ? tabs.filter((t) => t !== 'exporters') : tabs;
    if (!list.includes(tab)) tab = list[0];
    tabBar.replaceChildren(...list.map((t) => h('button', { class: t === tab ? 'on' : '', onclick: () => { tab = t; bar(); loadTop(); } }, t[0].toUpperCase() + t.slice(1))));
  }
  async function loadTop() {
    if (src() === 'all') return;
    const rows = await api(`/traffic/top?by=${tab}&minutes=${minutes.value}&limit=50${remoteSrc() ? '&source=' + src() : ''}`);
    note.textContent = remoteSrc() ? (rows[0] ? `Lists: the collector's last ${rows[0].window_minutes} minutes, reported ${ago(rows[0].reported_ms)}` : 'The collector has not reported traffic lists yet') : '';
    tableBox.replaceChildren(topTable(rows, { columns: colsFor[tab], onclick: (r) => { if (r.device_id) showDevice(r.device_id); else if (tab === 'conversations' || tab === 'talkers') { flowIp.value = r.key; loadFlows(true); } } }));
  }
  async function loadBySource() {
    const t = await api('/federation/traffic?minutes=' + minutes.value);
    const rows = [{ name: 'This ONO', value: 'local', ...t.local }, ...t.collectors.map((c) => ({ name: c.collector, value: String(c.collector_id), ...c }))];
    const total = rows.reduce((a, r) => a + r.bytes, 0) || 1;
    bySource.replaceChildren(h('h2', {}, 'By source'), h('table', {}, h('thead', {}, h('tr', {}, ['Source', 'Traffic', 'Share', 'Flows', 'Packets'].map((x, i) => h('th', { class: i ? 'num' : '' }, x)))),
      h('tbody', {}, rows.map((r) => h('tr', { class: 'click', title: 'Show only this source', onclick: () => { sourceF.value = r.value; store.set('ono.traffic.source', r.value); bar(); loadAll(); } },
        h('td', {}, r.name), h('td', { class: 'num' }, bytes(r.bytes)), h('td', { class: 'num' }, Math.round((r.bytes / total) * 100) + '%'), h('td', { class: 'num' }, num(r.flows)), h('td', { class: 'num' }, num(r.packets)))))));
  }
  async function loadFlows(asked) {
    const remote = remoteSrc();
    const p = new URLSearchParams({ minutes: Math.min(Number(minutes.value), 1440), limit: 200 });
    if (flowIp.value) p.set('ip', flowIp.value.trim());
    if (flowPort.value) p.set('port', flowPort.value);
    flowsShownFor = src();
    if (remote && !asked) {
      flowsBox.replaceChildren(empty('Search this collector', 'Raw flow records stay on the collector. Search asks it for up to 200 records of the chosen period (at most 24 hours), filtered by IP and port; every search is logged.'));
      return;
    }
    let rows;
    if (remote) {
      flowsBox.replaceChildren(h('p', { class: 'muted' }, 'Asking the collector…'));
      try { rows = (await api(`/federation/collectors/${src()}/flows?` + p)).rows; } catch (e) { flowsBox.replaceChildren(empty('No answer', e.message)); return; }
    } else rows = await api('/flows?' + p);
    flowsBox.replaceChildren(rows.length ? h('table', {}, h('thead', {}, h('tr', {}, ['Received', 'Exporter', 'Source', 'Destination', 'Proto', 'Bytes', 'Packets', 'Sampling'].map((t) => h('th', {}, t)))),
      h('tbody', {}, rows.map((f) => h('tr', {}, h('td', { class: 'muted' }, new Date(f.received_ms).toLocaleTimeString()), h('td', { class: 'mono' }, f.exporter),
        h('td', { class: 'mono' }, `${f.src || '–'}${f.src_port != null ? ':' + f.src_port : ''}`), h('td', { class: 'mono' }, `${f.dst || '–'}${f.dst_port != null ? ':' + f.dst_port : ''}`),
        h('td', {}, protoName(f.protocol)), h('td', { class: 'num' }, bytes(f.bytes)), h('td', { class: 'num' }, num(f.packets)),
        h('td', { class: 'muted' }, f.sampling_interval ? '1:' + f.sampling_interval : 'unknown'))))) : empty('No flow records', 'Raw records are kept for the configured retention (default 48 hours).'));
  }
  const loadAll = async () => {
    const s = src();
    topCard.hidden = s === 'all'; bySource.hidden = s !== 'all'; flowsCard.hidden = s === 'all';
    searchBtn.hidden = !remoteSrc();
    flowsTitle.textContent = remoteSrc() ? 'Flow records on the collector' : 'Recent flow records';
    if (s !== 'local') note.textContent = '';
    areaChart(chart, await api('/traffic/series?minutes=' + minutes.value + (s !== 'local' ? '&source=' + s : '')), { minutes: Number(minutes.value) });
    if (s === 'all') await loadBySource(); else await loadTop();
    if (s === 'local') await loadFlows();
    else if (remoteSrc() && flowsShownFor !== s) await loadFlows(false);
  };
  const cs = await collectorsList();
  if (cs.length) {
    sourceF.replaceChildren(h('option', { value: 'local' }, 'This ONO'), h('option', { value: 'all' }, 'Every site (this ONO + collectors)'),
      ...cs.map((c) => h('option', { value: String(c.id) }, c.name)));
    const want = store.get('ono.traffic.source') || 'local';
    sourceF.value = [...sourceF.options].some((o) => o.value === want) ? want : 'local';
    sourceF.hidden = false;
  }
  minutes.addEventListener('change', loadAll);
  let t; [flowIp, flowPort].forEach((i) => {
    i.addEventListener('input', () => { if (remoteSrc()) return; clearTimeout(t); t = setTimeout(loadFlows, 300); });
    i.addEventListener('keydown', (e) => { if (e.key === 'Enter' && remoteSrc()) loadFlows(true); });
  });
  bar();
  every(30000, loadAll);
}

// ---------- Exporters ----------
// ---------- traffic analysis ----------
// Applications and categories are named from ports (no packet inspection);
// countries come from the IP-to-country database (DB-IP Lite by default).
const SVG_NS = 'http://www.w3.org/2000/svg';
function svgEl(tag, attrs, ...kids) {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs || {})) if (v != null) el.setAttribute(k, v);
  for (const kid of kids.flat()) if (kid != null) el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  return el;
}
const svgTitle = (text) => svgEl('title', {}, text);
const sharePct = (part, whole) => (whole > 0 ? Math.round((part / whole) * 1000) / 10 : 0);
let regionNames = null;
function countryName(code) {
  try { regionNames = regionNames || new Intl.DisplayNames([navigator.language || 'en'], { type: 'region' }); return regionNames.of(code) || code; }
  catch { return code; }
}

// Ranked horizontal bars, largest first, one hue; the figure is printed on every row.
function rankedBars(rows, value, fmt, label, onclick) {
  const max = Math.max(1, ...rows.map(value));
  return h('div', { class: 'ranked' }, rows.flatMap((r) => {
    const v = value(r);
    const tip = `${typeof label(r) === 'string' ? label(r) : r.name}: ${fmt(v)}`;
    return [h('div', { class: 'name', title: tip }, label(r)),
      h('div', { class: 'track', title: tip, style: onclick ? { cursor: 'pointer' } : {}, onclick: onclick ? () => onclick(r) : null },
        h('div', { class: 'fill', style: { width: `${(v / max) * 100}%` } })),
      h('div', { class: 'val' }, fmt(v))];
  }));
}

// One whole split into at most six parts plus Other, with a legend of names and figures.
function splitBar(rows) {
  const total = rows.reduce((a, r) => a + r.bytes, 0);
  if (!total) return empty('No traffic in this period', '');
  let parts = rows.filter((r) => r.name !== 'Other').slice(0, 6);
  const rest = total - parts.reduce((a, r) => a + r.bytes, 0);
  if (rest > 0) parts = [...parts, { name: 'Other', bytes: rest }];
  const color = (i, r) => (r.name === 'Other' ? 'var(--viz-other)' : `var(--viz-${i + 1})`);
  return h('div', {},
    h('div', { class: 'split', role: 'img', 'aria-label': 'Traffic by category' }, parts.map((r, i) => {
      const p = sharePct(r.bytes, total);
      return h('div', { title: `${r.name}: ${bytes(r.bytes)} (${p}%)`, style: { flex: `${r.bytes} 1 0`, background: color(i, r) } }, p >= 9 ? `${Math.round(p)}%` : '');
    })),
    h('div', { class: 'split-legend' }, parts.flatMap((r, i) => [h('span', { class: 'sw', style: { background: color(i, r) } }), h('span', {}, r.name),
      h('span', { class: 'val' }, bytes(r.bytes)), h('span', { class: 'val' }, `${sharePct(r.bytes, total)}%`)])));
}

// Who an outside address belongs to, in one line: "Quad9 (AS19281) · dns9.quad9.net · CH".
function ownerText(o) {
  if (!o) return '';
  return [o.org ? `${o.org}${o.asn ? ` (AS${o.asn})` : ''}` : (o.asn ? `AS${o.asn}` : ''), o.name, o.country].filter(Boolean).join(' · ');
}
// A short owner name for a label: the organisation's first words.
function shortOrg(org) {
  const s = (org || '').replace(/,?\s+(inc|llc|ltd|limited|gmbh|corp|corporation|co|b\.v|s\.a|pty)\.?$/i, '');
  return s.length > 18 ? s.slice(0, 17) + '…' : s;
}

// Source-to-destination flow diagram: band width is traffic.
function sankey(pairs) {
  if (!pairs.length) return empty('No conversations in this period', '');
  // A device name, else the address with its owner and country (outside addresses).
  const name = (ip, label, o) => label || (o && (o.org || o.country) ? [o.org ? shortOrg(o.org) : ip, o.country].filter(Boolean).join(' · ') : ip);
  const side = (key, labelKey) => {
    const m = new Map();
    for (const p of pairs) {
      const k = p[key];
      const o = p[key + '_owner'];
      const e = m.get(k) || { id: k, label: name(k, p[labelKey], o), tip: o ? `${k}: ${ownerText(o)}` : null, device: p[key + '_device'], bytes: 0 };
      e.bytes += p.bytes; m.set(k, e);
    }
    return [...m.values()].sort((a, b) => b.bytes - a.bytes);
  };
  const left = side('src', 'src_label'), right = side('dst', 'dst_label');
  const total = pairs.reduce((a, p) => a + p.bytes, 0) || 1;
  const gap = 6, W = 800, x0 = 200, x1 = 600, nodeW = 10;
  const H0 = Math.max(160, Math.max(left.length, right.length) * 26);
  const scale = (n) => (H0 - gap * (n - 1)) / total;
  // Each node gets at least a label's height of room; its bar stays proportional.
  const place = (nodes) => { let y = 0; const k = scale(nodes.length); for (const n of nodes) { n.y = y; n.h = Math.max(2, n.bytes * k); n.out = 0; y += Math.max(n.h, 16) + gap; } return y - gap; };
  const H = Math.max(place(left), place(right));
  const L = new Map(left.map((n) => [n.id, n])), R = new Map(right.map((n) => [n.id, n]));
  const kL = scale(left.length), kR = scale(right.length);
  const bands = [...pairs].sort((a, b) => b.bytes - a.bytes).map((p) => {
    const a = L.get(p.src), b = R.get(p.dst);
    const ha = Math.max(1, p.bytes * kL), hb = Math.max(1, p.bytes * kR);
    const ya = a.y + a.out, yb = b.y + b.out; a.out += ha; b.out += hb;
    const xa = x0 + nodeW, xb = x1, mx = (xa + xb) / 2;
    const d = `M${xa},${ya}C${mx},${ya} ${mx},${yb} ${xb},${yb}L${xb},${yb + hb}C${mx},${yb + hb} ${mx},${ya + ha} ${xa},${ya + ha}Z`;
    return svgEl('path', { class: 'band', d }, svgTitle(`${a.label} → ${b.label}: ${bytes(p.bytes)}, ${num(p.flows)} flows`));
  });
  const nodeEls = (nodes, x, anchor, tx) => nodes.map((n) => svgEl('g', { style: n.device ? 'cursor:pointer' : null, onclick: null },
    svgEl('rect', { x, y: n.y, width: nodeW, height: n.h, rx: 2 }, svgTitle(`${n.tip || n.label}: ${bytes(n.bytes)}`)),
    svgEl('text', { x: tx, y: n.y + n.h / 2, 'dominant-baseline': 'middle', 'text-anchor': anchor }, n.label.length > 28 ? n.label.slice(0, 27) + '…' : n.label, n.tip ? svgTitle(n.tip) : null)));
  const svg = svgEl('svg', { class: 'sankey', viewBox: `0 0 ${W} ${H}`, width: '100%', role: 'img', 'aria-label': 'Top talkers: sources on the left, destinations on the right' },
    ...bands, ...nodeEls(left, x0, 'end', x0 - 6), ...nodeEls(right, x1, 'start', x1 + nodeW + 6));
  // Clicking a node with a device opens it.
  svg.querySelectorAll('g').forEach((g, i) => {
    const n = i < left.length ? left[i] : right[i - left.length];
    if (n && n.device) g.addEventListener('click', () => showDevice(n.device));
  });
  return svg;
}

// Countries shaded by traffic: one hue, five classes on a log scale.
function worldMap(world, countries) {
  const by = new Map(countries.map((c) => [c.code, c]));
  const vals = countries.map((c) => c.bytes).filter((b) => b > 0);
  const lo = Math.log10(Math.min(...vals, 1e12)), hi = Math.log10(Math.max(...vals, 1));
  const cls = (b) => (hi <= lo ? 5 : 1 + Math.min(4, Math.floor(((Math.log10(b) - lo) / (hi - lo)) * 5)));
  const svg = svgEl('svg', { class: 'world', viewBox: '0 20 720 290', width: '100%', role: 'img', 'aria-label': 'Traffic by country' },
    world.map((c) => {
      const d = by.get(c.c);
      return svgEl('path', { d: c.d, fill: d ? `var(--seq-${cls(d.bytes)})` : 'var(--panel-2)' },
        svgTitle(d ? `${c.n}: ${bytes(d.bytes)}, ${num(d.flows)} flows, ${num(d.addresses)} addresses` : `${c.n}: no traffic`));
    }));
  const edges = [1, 2, 3, 4, 5].map((k) => 10 ** (lo + ((hi - lo) * (k - 1)) / 5));
  const legend = h('div', { class: 'seq-legend' }, 'less', ...[1, 2, 3, 4, 5].map((k) => h('span', { class: 'sw', title: `from ${bytes(edges[k - 1])}`, style: { background: `var(--seq-${k})` } })), 'more');
  return h('div', {}, svg, vals.length ? legend : null);
}

async function analysis() {
  const saved = store.get('ono.analysis.minutes') || '60';
  const minutes = h('select', { onchange: () => { store.set('ono.analysis.minutes', minutes.value); load(); } },
    [['15', 'Last 15 min'], ['60', 'Last hour'], ['360', 'Last 6 hours'], ['1440', 'Last 24 hours'], ['10080', 'Last 7 days'], ['43200', 'Last 30 days']]
      .map(([v, t]) => h('option', { value: v, selected: v === saved }, t)));
  const note = h('span', { class: 'muted' });
  const body = h('div', { class: 'analysis' });
  view.append(h('div', { class: 'row', style: { marginBottom: '12px' } }, minutes, note, h('span', { class: 'spacer' }), h('a', { href: '#/traffic' }, 'Conversations and flow records →')), body);
  let world = null;
  const card = (title, help, ...kids) => h('div', { class: 'card' }, h('h2', {}, title), help ? h('p', { class: 'muted', style: { marginTop: '-6px' } }, help) : null, ...kids);
  async function load() {
    const [d, w] = await Promise.all([api('/traffic/analysis?minutes=' + minutes.value), world ? Promise.resolve(world) : fetch('/world.json').then((r) => r.json()).catch(() => [])]);
    world = w;
    note.textContent = `${bytes(d.total.bytes)} in ${num(d.total.flows)} flows`;
    if (!d.total.flows) { body.replaceChildren(card('No traffic in this period', null, empty('Nothing received', 'Point NetFlow, IPFIX or sFlow exporters at ONO (see Exporters), or pick a longer period.'))); return; }
    const apps = d.applications.filter((a) => a.name !== 'Other');
    const appLabel = (r) => h('span', {}, r.name, ' ', h('span', { class: 'muted' }, r.category));
    const g = d.geo;
    const geoCard = card('Countries', 'Public addresses only; traffic to and from each country.',
      !g.available
        ? empty('No country database yet', g.error ? `ONO could not get it: ${g.error}.` : 'ONO downloads DB-IP Lite shortly after it starts (Settings: [geo] in ono.toml). Without internet access, place a .mmdb file and set [geo] file.')
        : [world.length ? worldMap(world, d.countries) : null,
          d.countries.length
            ? h('table', {}, h('thead', {}, h('tr', {}, ['Country', 'Traffic', 'Share', 'Flows', 'Addresses'].map((x, i) => h('th', { class: i ? 'num' : '' }, x)))),
              h('tbody', {}, d.countries.slice(0, 15).map((c) => h('tr', {}, h('td', {}, countryName(c.code), ' ', h('span', { class: 'muted mono' }, c.code)),
                h('td', { class: 'num' }, bytes(c.bytes)), h('td', { class: 'num' }, `${sharePct(c.bytes, g.public_bytes)}%`), h('td', { class: 'num' }, num(c.flows)), h('td', { class: 'num' }, num(c.addresses))))))
            : h('p', { class: 'muted' }, 'No traffic to public addresses in this period.'),
          g.attribution ? h('p', { class: 'muted', style: { fontSize: '12px' } }, h('a', { href: 'https://db-ip.com', target: '_blank', rel: 'noopener' }, 'IP Geolocation by DB-IP'), ' (CC BY 4.0)') : null]);
    geoCard.classList.add('wide');
    const talkers = card('Top talkers', 'The 15 busiest source → destination pairs. Click a device to open it.', sankey(d.talkers));
    talkers.classList.add('wide');
    const categories = card('Categories', null, splitBar(d.categories));
    categories.classList.add('wide');
    // Who the busiest outside addresses belong to.
    const ow = d.owners || {};
    const outsideRows = d.outside || [];
    const outside = card('Outside addresses', 'The busiest public addresses: who holds the network (AS), the reverse DNS name and the country. Click an address for its registration record.',
      !outsideRows.length ? h('p', { class: 'muted' }, 'No traffic to public addresses in this period.')
        : h('div', { class: 'table-scroll' }, h('table', {}, h('thead', {}, h('tr', {}, ['Address', 'Network', 'Country', 'Traffic', 'Flows'].map((x, i) => h('th', { class: i > 2 ? 'num' : '' }, x)))),
          h('tbody', {}, outsideRows.map((a) => h('tr', {},
            h('td', {}, h('a', { class: 'mono', href: `https://rdap.org/ip/${encodeURIComponent(a.ip)}`, target: '_blank', rel: 'noopener noreferrer', title: 'Registration record (RDAP) of this address' }, a.ip),
              h('div', { class: 'muted', style: { fontSize: '12px', wordBreak: 'break-all' } }, a.name || (a.name_pending ? 'looking up the name…' : (ow.reverse_dns ? 'no DNS name' : '')))),
            h('td', {}, a.org || (a.asn ? '' : h('span', { class: 'muted' }, ow.available ? 'unknown' : '–')),
              a.asn ? h('div', { class: 'muted mono', style: { fontSize: '12px' } }, `AS${a.asn}`) : null),
            h('td', {}, a.country ? [countryName(a.country), ' ', h('span', { class: 'muted mono' }, a.country)] : h('span', { class: 'muted' }, '–')),
            h('td', { class: 'num', style: { whiteSpace: 'nowrap' } }, bytes(a.bytes)), h('td', { class: 'num' }, num(a.flows))))))),
      !ow.available ? h('p', { class: 'muted', style: { fontSize: '12px' } }, ow.error ? `No network database: ${ow.error}.` : 'The network (AS) database is not loaded yet; ONO downloads DB-IP ASN Lite shortly after it starts ([geo] in ono.toml).') : null);
    outside.classList.add('wide');
    const orgs = d.organisations || [];
    const orgCard = card('Networks', 'Traffic to and from public addresses by the organisation that holds their network (AS).',
      !ow.available ? empty('No network database yet', ow.error ? `ONO could not get it: ${ow.error}.` : 'ONO downloads DB-IP ASN Lite shortly after it starts. Without internet access, place a .mmdb ASN database and set [geo] asn_file.')
        : orgs.length ? [rankedBars(orgs.slice(0, 12), (r) => r.bytes, bytes, (r) => h('span', { title: `${r.org || 'AS' + r.asn}: ${num(r.addresses)} addresses, ${num(r.flows)} flows` }, r.org || `AS${r.asn}`, ' ', h('span', { class: 'muted mono' }, `AS${r.asn}`))),
          ow.attribution ? h('p', { class: 'muted', style: { fontSize: '12px' } }, h('a', { href: 'https://db-ip.com', target: '_blank', rel: 'noopener' }, 'IP data by DB-IP'), ' (CC BY 4.0)') : null]
          : h('p', { class: 'muted' }, 'No traffic to public addresses in this period.'));
    // Names still being looked up show on a quick second load.
    if (outsideRows.some((a) => a.name_pending) && !pendingTimer) pendingTimer = setTimeout(() => { pendingTimer = null; if (document.body.contains(body)) load().catch(() => {}); }, 8000);
    fill(body,
      categories, talkers, outside,
      card('Protocols', null, rankedBars(d.protocols.slice(0, 8), (r) => r.bytes, bytes, (r) => r.name)),
      card('Applications', 'By port and protocol: encrypted traffic shows as TLS or QUIC, not the service inside.', apps.length ? rankedBars(apps.slice(0, 12), (r) => r.bytes, bytes, appLabel) : empty('No recognised applications', '')),
      card('Flows by application', null, rankedBars([...apps].sort((a, b) => b.flows - a.flows).slice(0, 12), (r) => r.flows, num, appLabel)),
      card('Average flow size', 'Bytes per flow, applications with at least 5 flows.', rankedBars([...apps].filter((a) => a.flows >= 5).sort((a, b) => b.avg_flow_bytes - a.avg_flow_bytes).slice(0, 12), (r) => r.avg_flow_bytes, bytes, appLabel)),
      d.unknown_ports.length ? card('Unrecognised ports', 'Traffic ONO has no name for (shown as Other above).',
        h('table', {}, h('thead', {}, h('tr', {}, ['Port', 'Traffic', 'Flows'].map((x, i) => h('th', { class: i ? 'num' : '' }, x)))),
          h('tbody', {}, d.unknown_ports.slice(0, 10).map((u) => h('tr', {}, h('td', { class: 'mono' }, `${u.protocol} ${u.port ?? ''}`), h('td', { class: 'num' }, bytes(u.bytes)), h('td', { class: 'num' }, num(u.flows))))))) : null,
      orgCard,
      geoCard);
  }
  let pendingTimer = null;
  every(60000, () => load().catch((e) => body.replaceChildren(empty('Could not load the analysis', e.message))));
}

async function exporters() {
  const box = h('div'), stats = h('div'), howTo = h('div');
  // Senders whose datagrams are dropped never reach the list above.
  const droppedCard = h('div', { class: 'card', hidden: true });
  // Instructions with the port (and, for a loopback listener, the address)
  // the collector really listens on.
  let shownFor = null;
  const renderHowTo = (listen) => {
    if (listen === shownFor) return;
    shownFor = listen;
    const m = /^\[?(.*?)\]?:(\d+)$/.exec(listen || '');
    const host = m ? m[1] : '', port = m ? m[2] : '2055';
    const local = host === '127.0.0.1' || host === '::1';
    const dest = local ? `${host}:${port}` : `<this server>:${port}`;
    howTo.replaceChildren(
      h('p', {}, local
        ? `ONO listens on ${dest} (this machine only): exporters on this machine send there. To receive from other devices, set the NetFlow listen address to a LAN address or 0.0.0.0.`
        : `Configure routers, firewalls or switches to export flows to this server on UDP port ${port}. ONO decodes NetFlow v5 and v9, IPFIX and sFlow v5 (sFlow: the sFlow port, 6343 by default).`),
      h('ul', {},
        h('li', {}, `OPNsense: Reporting → NetFlow, add destination ${local ? dest : '<this server>:' + port} (v9 or v5). Keep Insight's own 127.0.0.1:2055.`),
        h('li', {}, `pfSense: install softflowd, version 9, host = this server, port ${port}.`),
        h('li', {}, `Cisco IOS: flow exporter → destination <ip>, transport udp ${port}, export-protocol netflow-v9 (or ipfix).`),
        h('li', {}, `MikroTik: IP → Traffic Flow, version 9 or IPFIX, target <ip>:${port}.`),
        h('li', {}, `Linux: softflowd -i eth0 -n <ip>:${port} -v 9.`)),
      h('p', { class: 'muted' }, `Windows: allow inbound UDP ${port} in Windows Defender Firewall for remote exporters. Test locally with: ono generate ${local ? dest : '127.0.0.1:' + port}`));
  };
  view.append(h('div', { class: 'card' }, h('h2', {}, 'Exporters'), box), h('div', { style: { height: '16px' } }),
    droppedCard,
    h('div', { class: 'card' }, h('h2', {}, 'Collector health'), stats), h('div', { style: { height: '16px' } }),
    h('div', { class: 'card' }, h('h2', {}, 'Sending flows to ONO'), howTo));
  every(10000, async () => {
    const [rows, s] = await Promise.all([api('/exporters'), api('/stats')]);
    renderHowTo(s.netflow?.listen);
    const dropped = s.netflow?.dropped_senders || [];
    droppedCard.hidden = !dropped.length;
    droppedCard.style.marginBottom = '16px';
    droppedCard.replaceChildren(h('h2', {}, 'Dropped senders'),
      h('p', { class: 'muted' }, 'Datagrams from these addresses were dropped, so they do not appear as exporters (or only partly). Not allowed: add them to the allowed exporters, or empty that list. Undecodable: the error says why.'),
      h('table', {}, h('thead', {}, h('tr', {}, ['Sender', 'Last dropped', 'Not allowed', 'Undecodable', 'Last error'].map((t, i) => h('th', { class: i === 2 || i === 3 ? 'num' : '' }, t)))),
        h('tbody', {}, dropped.map((d) => h('tr', {}, h('td', { class: 'mono' }, d.ip), h('td', {}, ago(d.last_ms)),
          h('td', { class: 'num' }, num(d.not_allowed)), h('td', { class: 'num' }, num(d.undecodable)),
          h('td', { class: 'muted', style: { wordBreak: 'break-word' } }, d.last_error || ''))))));
    box.replaceChildren(rows.length ? h('table', {}, h('thead', {}, h('tr', {}, ['Exporter', 'Protocol', 'Source ID', 'Last packet', 'Packets', 'Flows', 'Missing', 'Restarts', 'Rejected', 'No template', 'Sampling'].map((t, i) => h('th', { class: i > 3 ? 'num' : '' }, t)))),
      h('tbody', {}, rows.map((e) => h('tr', {}, h('td', {}, endpoint(e.ip, e.label)), h('td', {}, e.protocol || '–'), h('td', {}, e.source_id), h('td', {}, ago(e.last_seen)),
        h('td', { class: 'num' }, num(e.packets)), h('td', { class: 'num' }, num(e.flows)),
        h('td', { class: 'num', title: 'export packets missing from sequence numbers (upper bound)' }, num(e.seq_missing)),
        h('td', { class: 'num' }, num(e.restarts)), h('td', { class: 'num' }, num(e.rejected)),
        h('td', { class: 'num', title: 'data FlowSets received before their template' }, num(e.unknown_template_flowsets)),
        h('td', { class: 'num' }, e.sampling_interval ? '1:' + e.sampling_interval : 'unknown')))))
      : empty('No exporters yet', 'Nothing has sent NetFlow to this server.'));
    const c = s.netflow.collector;
    stats.replaceChildren(c ? h('dl', { class: 'grid cards' }, ...[
      ['Listening', s.netflow.listen], ['Datagrams', num(c.datagrams_received)], ['Received', bytes(c.bytes_received)], ['Flows decoded', num(c.flows)],
      ['Malformed', num(c.malformed)], ['Queue drops', num(c.queue_drops)], ['Not allowed', num(c.not_allowed)], ['Templates cached', num(c.templates_cached)],
      ['Store drops', num(s.storage.queue_drops)], ['Database', bytes(s.storage.db_bytes)]].map(([l, v]) => h('div', { class: 'stat' }, h('div', { class: 'l' }, l), h('div', { style: { fontWeight: 600 } }, v))))
      : empty('Collector not running', s.netflow.error || 'NetFlow collection is disabled in Settings.'));
  });
}

// ---------- Discovery ----------
async function discovery() {
  const status = h('div'), runs = h('div');
  const nets = h('input', { type: 'text', placeholder: 'e.g. 192.168.1.0/24, 10.0.0.1, 2001:db8:1::/120 (blank = configured / attached networks)', style: { width: '100%', maxWidth: '520px' } });
  view.append(h('div', { class: 'card' }, h('h2', {}, 'Run discovery'),
    h('div', { class: 'row' }, nets, h('button', { class: 'primary', onclick: async () => {
      const networks = nets.value.split(/[\s,]+/).filter(Boolean);
      try { await api('/discovery/run', { method: 'POST', body: JSON.stringify({ networks }) }); toast('Discovery started'); } catch (e) { toast(e.message); }
    } }, 'Scan')), h('p', { class: 'muted' }, 'Discovery pings and TCP-probes each address, reads the ARP table, resolves names, and queries SNMP (system info, interfaces, LLDP/CDP neighbors, switch port tables, router ARP tables) to draw the map. Only scan networks you administer.'),
    status), h('div', { style: { height: '16px' } }), h('div', { class: 'card' }, h('h2', {}, 'History'), runs));
  every(2000, async () => {
    const d = await api('/discovery/status');
    const s = d.status;
    const pct = s.total ? (s.probed / s.total * 100) : 0;
    status.replaceChildren(s.running
      ? h('div', {}, h('div', { class: 'row' }, h('b', {}, `Scanning ${s.networks.join(', ')}`), h('span', { class: 'muted' }, `${s.phase} · ${s.probed}/${s.total} probed · ${s.found} found`)),
        h('div', { class: 'progress', style: { marginTop: '8px' } }, h('div', { style: { width: pct + '%' } })))
      : h('div', { class: 'muted' }, `Idle. Last finished ${ago(s.last_finished_ms)}.`, s.next_run_ms ? ` Next scheduled run ${new Date(s.next_run_ms).toLocaleTimeString()}.` : ' Scheduled runs are off.',
        s.icmp === false && s.started_ms ? ' ICMP was unavailable, so hosts were detected by TCP and ARP only.' : '', s.last_error ? h('div', { style: { color: 'var(--bad)' } }, s.last_error) : ''));
    runs.replaceChildren(d.runs.length ? h('table', {}, h('thead', {}, h('tr', {}, ['Started', 'Networks', 'Duration', 'Probed', 'Devices', 'SNMP', ''].map((t) => h('th', {}, t)))),
      h('tbody', {}, d.runs.map((r) => h('tr', {}, h('td', {}, when(r.started_ms)), h('td', { class: 'mono' }, r.networks), h('td', {}, r.finished_ms ? ((r.finished_ms - r.started_ms) / 1000).toFixed(0) + 's' : '–'),
        h('td', {}, num(r.hosts_probed)), h('td', {}, num(r.hosts_found)), h('td', {}, num(r.snmp_devices)), h('td', { style: { color: 'var(--bad)' } }, r.error || '')))))
      : empty('No discovery runs yet', ''));
  });
}

// ---------- Settings ----------
const FIELDS = {
  discovery: [['enabled', 'bool', 'Scheduled discovery'], ['networks', 'list', 'Networks', 'IPv4 or IPv6 CIDRs or addresses; blank = attached subnets. IPv6 prefixes from /112 are swept; larger ones (a /64) add the IPv6 neighbors inside them'], ['exclude', 'list', 'Exclude'],
    ['interval_minutes', 'num', 'Interval (minutes)', '0 = only when you press Scan now'], ['icmp', 'bool', 'ICMP ping'], ['tcp_ports', 'nums', 'TCP ports'],
    ['timeout_ms', 'num', 'Probe timeout (ms)'], ['workers', 'num', 'Parallel probes'], ['max_hosts', 'num', 'Maximum addresses per run'],
    ['reverse_dns', 'bool', 'Reverse DNS names'], ['arp', 'bool', 'Read ARP table'],
    ['ipv6', 'bool', 'IPv6 neighbors', 'Add IPv6 neighbors from the local neighbor cache: those inside an IPv6 network above, and the IPv6 addresses of devices found over IPv4'],
    ['identify', 'bool', 'Fingerprint devices', 'Work out what each device is with the methods below. Off turns all of them off'],
    ['mac_vendor', 'bool', '· MAC vendor', 'The maker from the MAC address. Sends nothing. For full coverage put the IEEE oui.csv next to the database'],
    ['ntp', 'bool', '· NTP', 'Asks each device for the time (UDP 123): finds GPS/PPS time servers'],
    ['netbios', 'bool', '· NetBIOS', 'Asks each device for its Windows name (UDP 137)'],
    ['mdns', 'bool', '· mDNS', 'Multicast on every local interface, then a query to each device: names, printers, Apple and smart-home devices'],
    ['ssdp', 'bool', '· UPnP', 'SSDP multicast on every local interface and the descriptions it points to: TVs, media players, routers'],
    ['banners', 'bool', '· SSH and HTTP banners', 'Reads the SSH greeting and web page title of devices with those ports open']],
  snmp: [['enabled', 'bool', 'SNMP discovery'], ['communities', 'secrets', 'Communities (v1/v2c)', 'Tried in order. Read-only communities are enough.'],
    ['timeout_ms', 'num', 'Timeout (ms)'], ['retries', 'num', 'Retries'], ['max_repetitions', 'num', 'GetBulk repetitions'], ['poll_minutes', 'num', 'Interface poll (minutes)']],
  proxmox: 'custom',
  vmware: 'custom',
  netflow: [['enabled', 'bool', 'NetFlow collector'], ['listen', 'text', 'Listen address', 'UDP address:port; restart required'], ['allow', 'list', 'Allowed exporters', 'blank = accept any'], ['queue', 'num', 'Receive queue']],
  storage: [['path', 'text', 'Database file', 'blank = next to the config file; restart required'], ['raw_retention_hours', 'num', 'Keep flow records (hours)'],
    ['aggregate_retention_days', 'num', 'Keep traffic history (days)'], ['max_db_mb', 'num', 'Database size limit (MB)']],
  monitor: [['enabled', 'bool', 'Availability monitoring', 'Routers, firewalls, switches, access points and servers are checked automatically; change it per device'],
    ['interval_seconds', 'num', 'Check every (seconds)'], ['fail_threshold', 'num', 'Failed checks before "down"'], ['timeout_ms', 'num', 'Check timeout (ms)']],
  alerts: [['min_severity', 'select:info,warning,critical', 'Send alerts at or above'],
    ['webhooks', 'secrets', 'Webhook URLs', 'Slack, Microsoft Teams, Discord, Mattermost or any JSON endpoint; separate several with spaces'],
    ['ntfy', 'secret', 'ntfy topic URL', 'Phone push notifications, e.g. https://ntfy.sh/your-private-topic'],
    ['exporter_silent_minutes', 'num', 'Report silent exporters after (minutes)', '0 = off'],
    ['interface_utilization_percent', 'num', 'Interface busy at (% of speed)', 'Monitored devices; from SNMP polling or sFlow counters. 0 = off'],
    ['traffic_threshold_mbps', 'num', 'Device traffic above (Mbit/s)', '5-minute average from flow data; 0 = off'],
    ['maintenance', 'lines', 'Maintenance windows', 'One per line, local time: "sun 02:00-04:00", "daily 23:30-00:30", "mon-fri 12:00-13:00". Events are kept but not sent.']],
  'alerts.email': [['smtp_host', 'text', 'SMTP server', 'Leave empty to turn email alerts off'], ['smtp_port', 'num', 'Port', '587 for STARTTLS, 465 for TLS'],
    ['security', 'select:starttls,tls,none', 'Security', '"none" only for a relay on your own network'], ['username', 'text', 'Username'], ['password', 'secret', 'Password'],
    ['from', 'text', 'From address', 'e.g. ONO <ono@example.com>'], ['to', 'list', 'Recipients', 'separate several with spaces']],
  syslog: [['enabled', 'bool', 'Syslog receiver', 'Point routers, switches, firewalls and servers at this machine to collect their logs'],
    ['listen', 'text', 'Listen address', 'UDP address:port; 514 needs privileges on Linux/FreeBSD (use e.g. 0.0.0.0:5514); restart required'],
    ['allow', 'list', 'Allowed senders', 'blank = accept any'],
    ['event_severity', 'select:0,1,2,3,4,5,6,7', 'Raise an event at or above', '0 emergency · 1 alert · 2 critical · 3 error · 4 warning · 5 notice · 6 info · 7 debug'],
    ['event_cooldown_minutes', 'num', 'Event cooldown per sender (minutes)']],
  traps: [['enabled', 'bool', 'SNMP trap receiver', 'SNMP v1/v2c traps, v3 traps and informs from switches and routers (link down/up, restarts, authentication failures). SNMPv3 users are set in the config file.'],
    ['listen', 'text', 'Listen address', 'UDP address:port; 162 needs privileges on Linux/FreeBSD and may be taken by the Windows SNMP Trap service; restart required'],
    ['communities', 'secrets', 'Accepted communities', 'blank = accept any']],
  reports: [['schedules', 'lines', 'Send a summary report', 'One per line, local time: "daily 08:00", "mon 07:30", "weekdays 18:00". Each report covers the time since the previous one.'],
    ['email', 'bool', 'By email', 'To the recipients under Email'], ['webhooks', 'bool', 'To the webhooks', 'A text summary plus the full report as JSON'], ['ntfy', 'bool', 'To ntfy', 'A one-line summary']],
  accounts: 'custom',
  oidc: [['enabled', 'bool', 'Single sign-on', 'OpenID Connect: authentik, Keycloak, Microsoft Entra ID, Okta, Google and others. Local accounts keep working as the emergency way in.'],
    ['issuer', 'text', 'Issuer URL', 'Exactly as the provider shows it, e.g. https://sso.example.com/application/o/ono/ (authentik)'],
    ['client_id', 'text', 'Client ID'], ['client_secret_file', 'text', 'Client secret file', 'Path of a file that holds only the secret (preferred). Set it in the config file; it cannot be changed here.'],
    ['client_secret', 'secret', 'Client secret', 'Used only when no file is set'],
    ['redirect_url', 'text', 'Redirect URL', 'Register exactly this with the provider: ' + location.origin + '/api/v1/auth/oidc/callback (use the address people open ONO at)'],
    ['scopes', 'list', 'Scopes', 'openid is required; the groups must be in the ID token'], ['groups_claim', 'text', 'Groups claim'],
    ['admin_groups', 'list', 'Administrator groups', 'Exact group names; members are administrators'],
    ['viewer_groups', 'list', 'Viewer groups', 'Members are read-only viewers. Users in none of the groups are refused.'],
    ['site_groups', 'map', 'Sites from groups', 'One per line: group = site, site (with spaces around =). Members see only those sites. When set, users in no site group (and no all-sites group) are refused.'],
    ['all_sites_groups', 'list', 'All-sites groups', 'Members see every site, whatever their site groups'],
    ['create_users', 'bool', 'Create accounts on first sign-in', 'Off = only users who have signed in before'],
    ['session_hours', 'num', 'Session length (hours)'], ['button_label', 'text', 'Button text']],
  ldap: [['enabled', 'bool', 'Directory sign-in', 'Active Directory, OpenLDAP, FreeIPA, Samba: people sign in on the normal form with their directory user name and password. Local accounts keep working as the emergency way in.'],
    ['url', 'locked', 'Directory URL', 'ldaps://dc1.corp.example, or ldap://… with StartTLS. Config file only: it decides where passwords are sent.'],
    ['starttls', 'bool', 'StartTLS', 'For ldap:// URLs (port 389)'],
    ['ca_file', 'locked', 'CA certificate file', 'blank = the certificate authorities this machine trusts. Config file only.'],
    ['bind_dn', 'text', 'Service account', 'DN of an account that may search users, e.g. CN=ono-svc,OU=Service,DC=corp,DC=example. blank = no service account; use the bind template.'],
    ['bind_password', 'secret', 'Service account password', 'Or bind_password_file in the config file (preferred)'],
    ['bind_template', 'text', 'Bind template (no service account)', '{user}@corp.example (Active Directory) or uid={user},ou=people,dc=example,dc=org'],
    ['user_base', 'text', 'User search base', 'e.g. DC=corp,DC=example'],
    ['user_filter', 'text', 'User filter', '{user} is the typed name; must find exactly one entry'],
    ['group_attribute', 'text', 'Group attribute', 'memberOf (Active Directory, OpenLDAP with the memberof overlay); blank = none'],
    ['group_base', 'text', 'Group search base', 'Also find groups that list the user (OpenLDAP groupOfNames, posixGroup). blank = no search'],
    ['group_filter', 'text', 'Group filter', '{dn} is the user\'s DN, {user} the typed name'],
    ['nested_groups', 'bool', 'Nested groups (Active Directory)', 'Include groups the user is in through other groups'],
    ['admin_groups', 'list', 'Administrator groups', 'Group names (the CN) or full DNs, any case; members are administrators'],
    ['viewer_groups', 'list', 'Viewer groups', 'Members are read-only viewers. Users in none of the groups are refused.'],
    ['site_groups', 'map', 'Sites from groups', 'One per line: group = site, site (with spaces around =). Members see only those sites. When set, users in no site group (and no all-sites group) are refused.'],
    ['all_sites_groups', 'list', 'All-sites groups', 'Members see every site, whatever their site groups'],
    ['create_users', 'bool', 'Create accounts on first sign-in', 'Off = only users who have signed in before'],
    ['session_hours', 'num', 'Session length (hours)'], ['timeout_seconds', 'num', 'Directory timeout (seconds)']],
  kerberos: [['enabled', 'bool', 'Windows sign-in', 'People on domain-joined Windows PCs sign in with one click (Kerberos), no password. Needs ONO running on Windows in the domain, opened by its DNS name; see docs/KERBEROS.md.'],
    ['admin_groups', 'list', 'Administrator groups', 'CORP\\Group, the group name alone, or its SID (S-1-5-21-…); any case. Members are administrators.'],
    ['viewer_groups', 'list', 'Viewer groups', 'Members are read-only viewers. Users in none of the groups are refused.'],
    ['site_groups', 'map', 'Sites from groups', 'One per line: group = site, site (with spaces around =). Members see only those sites. When set, users in no site group (and no all-sites group) are refused.'],
    ['all_sites_groups', 'list', 'All-sites groups', 'Members see every site, whatever their site groups'],
    ['create_users', 'bool', 'Create accounts on first sign-in', 'Off = only users who have signed in before'],
    ['allow_ntlm', 'bool', 'Also accept NTLM', 'When Kerberos is not possible (ONO opened by IP address, no SPN). NTLM is weaker; leave off unless needed.'],
    ['session_hours', 'num', 'Session length (hours)'], ['button_label', 'text', 'Button text']],
  backups: [['enabled', 'bool', 'Scheduled configuration backups', 'Fetch each backup job at its interval. Off = only when you press ▶.'],
    ['keep_versions', 'num', 'Versions kept per backup', 'Only changed configurations add a version; the oldest go first']],
  backup: 'custom',
  server: [['listen', 'text', 'Dashboard address', 'Use 0.0.0.0:8787 to allow other machines (a token is then required); restart required'], ['token', 'secret', 'Access token'],
    ['tls', 'bool', 'HTTPS', 'Serve the dashboard over HTTPS; restart required'], ['cert', 'text', 'Certificate file (PEM)', 'blank = generate a self-signed certificate next to the config file'], ['key', 'text', 'Private key file (PEM)']],
};
async function settings() {
  const { config, path, managed_by: managedBy, writable } = await api('/config');
  let tab = 'discovery';
  const tabBar = h('div', { class: 'tabs' }), form = h('div', { class: 'form' });
  // A config generated by the OPNsense plugin is changed there; one ONO cannot
  // write would fail to save.
  const notice = managedBy ? h('div', { class: 'card', style: { marginBottom: '12px', borderColor: 'var(--warn)' } },
    h('b', {}, 'Read-only here. '), 'This configuration is generated by ' + managedBy + '. Change settings there and press Apply; this page shows them.')
    : (writable === false ? h('div', { class: 'card', style: { marginBottom: '12px', borderColor: 'var(--warn)' } },
      h('b', {}, 'Cannot save. '), 'ONO may not write ', h('span', { class: 'mono' }, path), '; edit the file as an administrator, or make it writable for the service account.') : null);
  if (notice) view.append(notice);
  view.append(h('div', { class: 'card' }, tabBar, form,
    h('div', { class: 'row', style: { marginTop: '18px' } }, managedBy ? null : h('button', { class: 'primary', onclick: save }, 'Save settings'),
      h('span', { class: 'muted' }, managedBy ? 'From ' : 'Saved to ', h('span', { class: 'mono' }, path)),
      h('span', { class: 'spacer' }),
      h('label', { class: 'pill' }, 'Theme ', h('select', { onchange: (e) => { store.set('ono.theme', e.target.value); applyTheme(); } },
        ['auto', 'light', 'dark'].map((t) => h('option', { value: t, selected: (store.get('ono.theme') || 'auto') === t }, t)))))));
  function render() {
    tabBar.replaceChildren(...Object.keys(FIELDS).map((t) => h('button', { class: t === tab ? 'on' : '', onclick: () => { tab = t; render(); } }, ({ snmp: 'SNMP', netflow: 'NetFlow', 'alerts.email': 'Email', accounts: 'Accounts', oidc: 'Single sign-on', ldap: 'Directory', kerberos: 'Windows sign-in', backups: 'Config backups', backup: 'Backup', proxmox: 'Proxmox', vmware: 'VMware' })[t] || t[0].toUpperCase() + t.slice(1))));
    if (tab === 'alerts' || tab === 'alerts.email') {
      const out = h('div', { class: 'help', style: { gridColumn: '1 / -1' } });
      queueMicrotask(() => form.append(h('div', { style: { gridColumn: '1 / -1' }, class: 'row' },
        h('button', { onclick: async () => {
          out.textContent = 'Sending… (save settings first so new URLs are used)';
          try {
            const r = await api('/alerts/test', { method: 'POST', body: '{}' });
            out.replaceChildren(...(r.results.length ? r.results.map((x) => h('div', { style: { color: x.ok ? 'var(--accent-2)' : 'var(--bad)' } }, `${x.destination}: ${x.ok ? 'delivered' : x.error}`)) : ['No destinations configured.']));
          } catch (e) { out.textContent = e.message; }
        } }, 'Send test notification'), out)));
    }
    form.style.display = '';
    if (FIELDS[tab] === 'custom') { form.replaceChildren(); (({ backup: backupPanel, proxmox: proxmoxPanel, vmware: vmwarePanel })[tab] || accountsPanel)(form); return; }
    if (tab === 'reports') queueMicrotask(() => form.append(h('div', { style: { gridColumn: '1 / -1' }, class: 'row' },
      h('a', { href: '#/reports' }, 'Open the report page →'),
      h('button', { onclick: async () => {
        try { const r = await api('/reports/send', { method: 'POST', body: JSON.stringify({ hours: 24 }) }); toast(r.ok ? `Report sent to ${r.sent} destination(s)` : r.errors.join('; ')); }
        catch (e) { toast(e.message); }
      } }, 'Send a report now'), h('span', { class: 'help' }, 'Save settings first.'))));
    form.replaceChildren(...FIELDS[tab].flatMap(([key, type, label, help]) => {
      const sec = tab.split('.').reduce((o, k) => o[k], config); const v = sec[key];
      let input;
      if (type.startsWith('select:')) input = h('select', { onchange: (e) => (sec[key] = typeof v === 'number' ? Number(e.target.value) : e.target.value) }, type.slice(7).split(',').map((o) => h('option', { value: o, selected: o === String(v) }, o)));
      else if (type === 'bool') input = h('input', { type: 'checkbox', checked: v, onchange: (e) => (sec[key] = e.target.checked) });
      else if (type === 'num') input = h('input', { type: 'number', value: v, min: 0, oninput: (e) => (sec[key] = Number(e.target.value)) });
      else if (type === 'lines') { input = h('textarea', { rows: 3, style: { width: '100%', maxWidth: '520px' }, oninput: (e) => (sec[key] = e.target.value.split('\n').map((l) => l.trim()).filter(Boolean)) }); input.value = (v || []).join('\n'); }
      else if (type === 'list' || type === 'nums' || type === 'secrets') input = h('input', { type: 'text', value: (v || []).join(', '), oninput: (e) => {
        const parts = e.target.value.split(/[\s,]+/).filter(Boolean); sec[key] = type === 'nums' ? parts.map(Number).filter((n) => n > 0 && n < 65536) : parts; } });
      else if (type === 'locked') input = h('input', { type: 'text', value: v || '(not set)', disabled: true, title: 'Set in the config file' });
      else if (type === 'map') {
        input = h('textarea', { rows: 3, style: { width: '100%', maxWidth: '520px' }, placeholder: 'CN=Paris NetOps,OU=Groups,DC=corp,DC=example = paris', oninput: (e) => {
          const m = {};
          for (const line of e.target.value.split('\n')) { const i = line.lastIndexOf(' = '); if (i < 1) continue; const g = line.slice(0, i).trim(), list = line.slice(i + 3).split(',').map((x) => x.trim()).filter(Boolean); if (g && list.length) m[g] = list; }
          sec[key] = m;
        } });
        input.value = Object.entries(v || {}).map(([g, list]) => `${g} = ${list.join(', ')}`).join('\n');
      }
      else input = h('input', { type: type === 'secret' ? 'password' : 'text', value: v, oninput: (e) => (sec[key] = e.target.value) });
      return [h('label', {}, label), input, help && h('div', { class: 'help' }, help)].filter(Boolean);
    }));
    if (tab === 'backups') form.append(h('div', { class: 'help', style: { gridColumn: '1 / -1' } }, `Backup profiles (logins, keys, commands): ${config.backups.profiles.length} configured. They are edited in the config file under [[backups.profiles]], not here. `, h('a', { href: '#/backups' }, 'Open configuration backups →')));
    if (tab === 'ldap') {
      const tu = h('input', { type: 'text', placeholder: 'directory user name', autocomplete: 'off' }), tp = h('input', { type: 'password', placeholder: 'their password', autocomplete: 'new-password' });
      const out = h('div', { class: 'help' });
      form.append(h('div', { style: { gridColumn: '1 / -1' } }, h('h3', {}, 'Test sign-in'),
        h('p', { class: 'muted' }, 'Save settings first. This checks a user against the directory step by step and shows the groups and role they would get, without signing in or creating an account.'),
        h('div', { class: 'row' }, tu, tp, h('button', { onclick: async () => {
          out.textContent = 'Checking…';
          try {
            const r = await api('/auth/ldap/test', { method: 'POST', body: JSON.stringify({ username: tu.value, password: tp.value }) }); tp.value = '';
            out.replaceChildren(...r.steps.map((x) => h('div', {}, '✓ ', x)),
              r.ok ? h('div', { style: { color: r.role && !r.verdict.startsWith('refused') ? 'var(--accent-2)' : 'var(--bad)', marginTop: '4px' } },
                `${r.verdict}${r.role ? ' as ' + r.role : ''}${Array.isArray(r.sites) ? ', sites: ' + r.sites.join(', ') : r.sites === 'all' ? ', all sites' : ''}`)
                : h('div', { style: { color: 'var(--bad)', marginTop: '4px' } }, (r.kind === 'credentials' ? 'Refused: ' : 'Directory problem: ') + r.error));
          } catch (x) { out.textContent = x.message; }
        } }, 'Test')), out));
    }
    if (tab === 'snmp') form.append(h('div', { class: 'help', style: { gridColumn: '1 / -1' } }, `SNMPv3 users: ${config.snmp.v3.length} configured (edit [[snmp.v3]] in the config file).`));
  }
  // Proxmox VE servers: hosts, bridges and guests from the API.
  function proxmoxPanel(form) {
    const p = config.proxmox;
    const wide = { gridColumn: '1 / -1' }, ro = !!managedBy;
    const field = (label, input, help) => [h('label', {}, label), input, help && h('div', { class: 'help' }, help)].filter(Boolean);
    const list = h('div', { style: wide }), status = h('div', { style: wide });
    function drawServers() {
      list.replaceChildren(...p.servers.map((s, i) => h('div', { class: 'card', style: { margin: '10px 0' } },
        h('div', { class: 'form' },
          ...field('API URL', h('input', { disabled: ro, type: 'text', value: s.url, placeholder: 'https://pve1.example.net:8006', oninput: (e) => (s.url = e.target.value.trim()) }), 'Any node of a cluster: the whole cluster is read'),
          ...field('Token ID', h('input', { disabled: ro, type: 'text', value: s.token_id, placeholder: 'ono@pve!observatory', oninput: (e) => (s.token_id = e.target.value.trim()) })),
          ...field('Token secret', h('input', { disabled: ro, type: 'password', value: s.token_secret, autocomplete: 'new-password', placeholder: s.token_secret_file ? 'from ' + s.token_secret_file : '', oninput: (e) => (s.token_secret = e.target.value.trim()) }),
            'After changing the URL or token ID, type the secret again'),
          ...field('CA certificate file', h('input', { disabled: ro, type: 'text', value: s.ca_file, placeholder: 'blank = this machine\'s trusted authorities', oninput: (e) => (s.ca_file = e.target.value.trim()) }),
            'The cluster\'s /etc/pve/pve-root-ca.pem, copied to this machine'),
          ...field('Check the certificate', h('input', { disabled: ro, type: 'checkbox', checked: s.verify_tls, onchange: (e) => (s.verify_tls = e.target.checked) }),
            'Turn off only for a test: the token is then sent to whoever answers at the URL'),
          ...field('Guest agent addresses', h('input', { disabled: ro, type: 'checkbox', checked: s.guest_agent, onchange: (e) => (s.guest_agent = e.target.checked) }),
            'Ask the QEMU guest agent of running VMs for their addresses')),
        !ro && h('button', { onclick: () => { p.servers.splice(i, 1); drawServers(); } }, 'Remove this server'))),
      ro ? (p.servers.length ? null : h('p', { class: 'muted' }, 'No Proxmox server yet. Add it on the firewall: Services > Network Observatory > Settings > Proxmox (API URL, token ID and token secret), then Apply.'))
        : h('button', { onclick: () => { p.servers.push({ url: '', token_id: '', token_secret: '', token_secret_file: '', ca_file: '', verify_tls: true, guest_agent: true }); drawServers(); } }, '+ Add a Proxmox server'));
    }
    async function drawStatus() {
      try {
        const st = await api('/proxmox');
        status.replaceChildren(h('h3', {}, 'Last read'),
          st.servers.length ? h('table', {}, h('tbody', {}, st.servers.map((s) => h('tr', {},
            h('td', { class: 'mono' }, s.url), h('td', {}, statusDot(s.ok ? 'up' : 'down')),
            h('td', {}, s.ok ? `${s.cluster ? 'cluster ' + s.cluster + ' · ' : ''}${num(s.nodes)} node(s), ${num(s.guests)} guest(s)` : s.error,
              (s.warnings || []).map((w) => h('div', { class: 'muted' }, w))),
            h('td', { class: 'muted' }, when(s.last_poll_ms))))))
            : h('p', { class: 'muted' }, st.running ? 'Reading…' : st.enabled ? 'Not read yet.' : (p.enabled ? 'No server added.' : 'Turned off.')),
          h('div', { class: 'row' }, h('button', { onclick: async () => {
            try { await api('/proxmox/poll', { method: 'POST', body: '{}' }); toast('Reading the Proxmox servers…'); setTimeout(drawStatus, 8000); } catch (e) { toast(e.message); }
          } }, 'Read now'), h('span', { class: 'help' }, ro ? 'Reads what the firewall last applied.' : 'Save settings first.')));
      } catch (e) { status.textContent = e.message; }
    }
    form.append(
      h('div', { class: 'help', style: wide }, 'Reads each host\'s bridges and NICs and every VM and container from the Proxmox VE API, so guests hang off their host and bridge on the map, a host with several NICs is one device, and VMs get their names. Read-only: create a token with the PVEAuditor role, on a Proxmox node:',
        h('pre', { class: 'mono', style: { whiteSpace: 'pre-wrap' } }, 'pveum user add ono@pve\npveum aclmod / -user ono@pve -role PVEAuditor\npveum user token add ono@pve observatory --privsep 0'),
        'Guest agent addresses also need VM.GuestAgent.Audit (Proxmox VE 9) or VM.Monitor (8).'),
      ...field('Read Proxmox VE', h('input', { disabled: ro, type: 'checkbox', checked: p.enabled, onchange: (e) => (p.enabled = e.target.checked) })),
      ...field('Read every (minutes)', h('input', { disabled: ro, type: 'number', min: 1, value: p.poll_minutes, oninput: (e) => (p.poll_minutes = Number(e.target.value)) })),
      ...field('Request timeout (ms)', h('input', { disabled: ro, type: 'number', min: 1000, value: p.timeout_ms, oninput: (e) => (p.timeout_ms = Number(e.target.value)) })),
      list, status);
    drawServers();
    drawStatus();
  }
  // VMware vSphere: ESXi hosts, port groups and VMs from a vCenter or a host.
  function vmwarePanel(form) {
    const p = config.vmware;
    const wide = { gridColumn: '1 / -1' }, ro = !!managedBy;
    const field = (label, input, help) => [h('label', {}, label), input, help && h('div', { class: 'help' }, help)].filter(Boolean);
    const list = h('div', { style: wide }), status = h('div', { style: wide });
    function drawServers() {
      list.replaceChildren(...p.servers.map((s, i) => h('div', { class: 'card', style: { margin: '10px 0' } },
        h('div', { class: 'form' },
          ...field('Address', h('input', { disabled: ro, type: 'text', value: s.url, placeholder: 'https://vcenter.example.net', oninput: (e) => (s.url = e.target.value.trim()) }),
            'A vCenter Server (every host it manages is read) or a standalone ESXi host'),
          ...field('User name', h('input', { disabled: ro, type: 'text', value: s.username, placeholder: 'ono@vsphere.local', autocomplete: 'off', oninput: (e) => (s.username = e.target.value.trim()) })),
          ...field('Password', h('input', { disabled: ro, type: 'password', value: s.password, autocomplete: 'new-password', placeholder: s.password_file ? 'from ' + s.password_file : '', oninput: (e) => (s.password = e.target.value) }),
            'After changing the address or user name, type the password again'),
          ...field('CA certificate file', h('input', { disabled: ro, type: 'text', value: s.ca_file, placeholder: 'blank = this machine\'s trusted authorities', oninput: (e) => (s.ca_file = e.target.value.trim()) }),
            'The vCenter\'s root certificate (from https://vcenter/certs/download.zip), or the ESXi host\'s /etc/vmware/ssl/rui.crt, copied to this machine'),
          ...field('Check the certificate', h('input', { disabled: ro, type: 'checkbox', checked: s.verify_tls, onchange: (e) => (s.verify_tls = e.target.checked) }),
            'Turn off only for a test: the password is then sent to whoever answers at the address')),
        !ro && h('button', { onclick: () => { p.servers.splice(i, 1); drawServers(); } }, 'Remove this server'))),
      ro ? (p.servers.length ? null : h('p', { class: 'muted' }, 'No VMware server yet. Add it on the firewall: Services > Network Observatory > Settings > VMware, then Apply.'))
        : h('button', { onclick: () => { p.servers.push({ url: '', username: '', password: '', password_file: '', ca_file: '', verify_tls: true }); drawServers(); } }, '+ Add a vCenter or ESXi host'));
    }
    async function drawStatus() {
      try {
        const st = await api('/vmware');
        status.replaceChildren(h('h3', {}, 'Last read'),
          st.servers.length ? h('table', {}, h('tbody', {}, st.servers.map((s) => h('tr', {},
            h('td', { class: 'mono' }, s.url), h('td', {}, statusDot(s.ok ? 'up' : 'down')),
            h('td', {}, s.ok ? `${s.clusters ? num(s.clusters) + ' cluster(s) · ' : ''}${num(s.hosts)} host(s), ${num(s.vms)} VM(s)` : s.error,
              s.ok && s.product ? h('div', { class: 'muted' }, s.product) : '',
              (s.warnings || []).map((w) => h('div', { class: 'muted' }, w))),
            h('td', { class: 'muted' }, when(s.last_poll_ms))))))
            : h('p', { class: 'muted' }, st.running ? 'Reading…' : st.enabled ? 'Not read yet.' : (p.enabled ? 'No server added.' : 'Turned off.')),
          h('div', { class: 'row' }, h('button', { onclick: async () => {
            try { await api('/vmware/poll', { method: 'POST', body: '{}' }); toast('Reading the VMware servers…'); setTimeout(drawStatus, 8000); } catch (e) { toast(e.message); }
          } }, 'Read now'), h('span', { class: 'help' }, ro ? 'Reads what the firewall last applied.' : 'Save settings first.')));
      } catch (e) { status.textContent = e.message; }
    }
    form.append(
      h('div', { class: 'help', style: wide }, 'Reads each ESXi host\'s NICs, switches and port groups and every VM from the vSphere API, so VMs hang off their host and port group on the map, a host with several NICs is one device, and VMs get their names and the addresses VMware Tools reports. Read-only: in the vSphere Client, create a user (for example ono@vsphere.local), then at the top of the inventory choose Add Permission, pick that user, the Read-only role and Propagate to children. On a standalone ESXi host do the same under Host > Actions > Permissions.'),
      ...field('Read VMware vSphere', h('input', { disabled: ro, type: 'checkbox', checked: p.enabled, onchange: (e) => (p.enabled = e.target.checked) })),
      ...field('Read every (minutes)', h('input', { disabled: ro, type: 'number', min: 1, value: p.poll_minutes, oninput: (e) => (p.poll_minutes = Number(e.target.value)) })),
      ...field('Request timeout (ms)', h('input', { disabled: ro, type: 'number', min: 1000, value: p.timeout_ms, oninput: (e) => (p.timeout_ms = Number(e.target.value)) })),
      list, status);
    drawServers();
    drawStatus();
  }
  async function save() {
    try {
      const r = await api('/config', { method: 'PUT', body: JSON.stringify(config) });
      toast(r.restart_required.length ? 'Saved. Restart ONO to apply: ' + r.restart_required.join(', ') : 'Saved. Changes apply on the next discovery run.');
    } catch (e) { toast('Not saved: ' + e.message); }
  }
  render();
}

// ---------- monitoring ----------
function monitorBox(d) {
  const box = h('div', {}, h('span', { class: 'muted' }, 'Loading…'));
  (async () => {
    const a = await api(`/devices/${d.id}/availability?days=7`);
    const sel = h('select', { onchange: async (e) => {
      const v = e.target.value; await api('/devices/' + d.id, { method: 'PATCH', body: JSON.stringify({ monitored: v === 'auto' ? 'auto' : v === 'on' }) });
      toast(v === 'off' ? 'Monitoring off for this device' : 'Monitoring updated');
    } }, [['auto', `Automatic (${a.monitored_auto && a.monitored ? 'on' : 'off'} for this type)`], ['on', 'Always monitor'], ['off', 'Never monitor']]
      .map(([v, t]) => h('option', { value: v, selected: v === (a.monitored_auto ? 'auto' : a.monitored ? 'on' : 'off') }, t)));
    const now = Date.now(), hour = 3600000, start = Math.floor(now / hour) * hour - 23 * hour;
    const at = new Map(a.points.map((p) => [p.t, p]));
    const cells = [];
    for (let t = start; t <= now; t += hour) {
      const p = at.get(t);
      const cls = !p ? '' : p.ok === p.checks ? 'ok' : p.ok === 0 ? 'bad' : 'part';
      cells.push(h('span', { class: cls, title: `${new Date(t).toLocaleString([], { hour: '2-digit', minute: '2-digit', day: 'numeric', month: 'short' })}: ${p ? `${p.ok}/${p.checks} ok${p.avg_rtt_ms != null ? `, ${p.avg_rtt_ms.toFixed(1)} ms` : ''}` : 'no checks'}` }));
    }
    const pct = (v) => v == null ? '–' : v.toFixed(v === 100 ? 0 : 2) + '%';
    const mute = h('select', { onchange: async (e) => {
      await api('/devices/' + d.id, { method: 'PATCH', body: JSON.stringify({ mute_minutes: Number(e.target.value) }) });
      toast(Number(e.target.value) ? 'Alerts muted' : 'Alerts unmuted');
    } }, [['0', a.muted_until ? 'Unmute' : 'Not muted'], ['60', 'Mute 1 hour'], ['480', 'Mute 8 hours'], ['1440', 'Mute 24 hours'], ['10080', 'Mute 7 days']]
      .map(([v, t]) => h('option', { value: v }, t)));
    fill(box,
      a.muted_until && h('div', { class: 'pill', style: { marginBottom: '6px' } }, '🔕 Alerts muted until ' + when(a.muted_until)),
      h('div', { class: 'row' }, a.state !== 'unknown' ? h('span', { class: 'pill' }, statusDot(a.state), a.state === 'up' ? 'Up' : 'Down', a.state_since ? ' since ' + ago(a.state_since).replace(' ago', '') : '') : h('span', { class: 'muted' }, 'Not checked yet'),
        a.state === 'up' && a.last_rtt_ms != null && h('span', { class: 'muted' }, `${a.last_rtt_ms} ms`), h('span', { class: 'spacer' }), sel, mute),
      h('div', { class: 'avail', title: 'Last 24 hours' }, cells),
      h('div', { class: 'muted' }, `Availability: ${pct(a.uptime_24h)} last 24 h · ${pct(a.uptime_7d)} last 7 days`));
  })().catch((e) => box.replaceChildren(h('span', { class: 'muted' }, e.message)));
  return box;
}

const EVENT_LABEL = { device_down: 'Device down', device_up: 'Device up', new_device: 'New device', interface_down: 'Interface down',
  interface_up: 'Interface up', exporter_silent: 'Exporter silent', exporter_resumed: 'Exporter resumed', inventory: 'Inventory', syslog: 'Syslog', trap: 'SNMP trap', test: 'Test',
  interface_high: 'Interface busy', interface_normal: 'Interface normal', traffic_high: 'High traffic', traffic_normal: 'Traffic normal',
  service_down: 'Service failing', service_up: 'Service working', cert_expiring: 'Certificate expiring',
  config_changed: 'Configuration changed', backup_failed: 'Backup failed', backup_recovered: 'Backup working',
  compliance_failed: 'Compliance rule broken', compliance_passed: 'Compliance rule met',
  collector_silent: 'Collector silent', collector_resumed: 'Collector reporting again' };
async function events() {
  const kind = h('select', {}, h('option', { value: '' }, 'All events'), Object.entries(EVENT_LABEL).map(([k, v]) => h('option', { value: k }, v)));
  const sev = h('select', {}, [['', 'Any severity'], ['warning', 'Warning and above'], ['critical', 'Critical only']].map(([v, t]) => h('option', { value: v }, t)));
  const openOnly = h('input', { type: 'checkbox' });
  const body = h('div');
  view.append(h('div', { class: 'card' }, h('div', { class: 'row', style: { marginBottom: '12px' } }, kind, sev, h('label', { class: 'pill' }, openOnly, 'Unacknowledged only'),
    h('span', { class: 'spacer' }), h('a', { href: '#/settings' }, 'Notification settings →'),
    h('button', { onclick: async () => { await api('/events/ack', { method: 'POST', body: '{"ids":[]}' }); load(); footer(); } }, 'Acknowledge all')), body));
  async function load() {
    const p = new URLSearchParams({ limit: 500 });
    if (kind.value) p.set('kind', kind.value);
    if (sev.value) p.set('min', sev.value);
    if (openOnly.checked) p.set('open', 'true');
    const r = await api('/events?' + p);
    body.replaceChildren(r.events.length ? h('table', {}, h('thead', {}, h('tr', {}, ['', 'When', 'Event', 'Details', ''].map((t) => h('th', {}, t)))),
      h('tbody', {}, r.events.map((e) => h('tr', { class: e.acknowledged ? 'acked' : '' },
        h('td', {}, h('span', { class: 'sev ' + e.severity, title: e.severity })),
        h('td', { class: 'muted', title: when(e.ts), style: { whiteSpace: 'nowrap' } }, ago(e.ts)),
        h('td', {}, h('div', {}, e.device_id ? h('a', { href: '#', onclick: (ev) => { ev.preventDefault(); showDevice(e.device_id); } }, e.subject) : e.subject),
          h('div', { class: 'muted' }, EVENT_LABEL[e.kind] || e.kind)),
        h('td', {}, e.message),
        h('td', {}, !e.acknowledged && h('button', { onclick: async () => { await api('/events/ack', { method: 'POST', body: JSON.stringify({ ids: [e.id] }) }); load(); footer(); } }, 'Ack'))))))
      : empty('No events', 'Down devices, new devices, interface changes and silent exporters appear here.'));
  }
  [kind, sev, openOnly].forEach((c) => c.addEventListener('change', load));
  every(15000, load);
}

// ---------- syslog ----------
const LEVELS = ['emerg', 'alert', 'crit', 'error', 'warn', 'notice', 'info', 'debug'];
const level = (sev) => sev == null ? h('span', { class: 'lvl' }, '–') : h('span', { class: 'lvl l' + sev }, LEVELS[sev] || sev);
function logTable(rows, { device = true } = {}) {
  return h('table', {}, h('thead', {}, h('tr', {}, ['Time', 'Level', device && 'Source', 'App', 'Message'].filter(Boolean).map((t) => h('th', {}, t)))),
    h('tbody', {}, rows.map((l) => h('tr', {},
      h('td', { class: 'muted', title: when(l.ts), style: { whiteSpace: 'nowrap' } }, new Date(l.ts).toLocaleTimeString()),
      h('td', {}, level(l.severity)),
      device && h('td', {}, l.device_id ? h('a', { href: '#', onclick: (e) => { e.preventDefault(); showDevice(l.device_id); } }, l.device || l.source_ip) : h('span', { class: 'mono' }, l.host || l.source_ip)),
      h('td', { class: 'muted' }, l.app || ''),
      h('td', { class: 'msg' }, l.message)))));
}
function deviceLogs(d) {
  const box = h('div', {}, h('span', { class: 'muted' }, 'Loading…'));
  api(`/logs?device=${d.id}&limit=15`).then((rows) => box.replaceChildren(rows.length ? logTable(rows, { device: false })
    : h('div', { class: 'muted' }, 'No syslog from this device. Point its syslog at this server (UDP 514) to collect logs.')))
    .catch((e) => box.replaceChildren(h('span', { class: 'muted' }, e.message)));
  return box;
}
async function logs() {
  const q = h('input', { type: 'search', placeholder: 'Search messages…', style: { width: '280px' } });
  const ip = h('input', { type: 'search', placeholder: 'Source IP', style: { width: '140px' } });
  const sev = h('select', {}, h('option', { value: '' }, 'All levels'), LEVELS.slice(0, 7).map((l, i) => h('option', { value: i }, `${l} and worse`)));
  const live = h('input', { type: 'checkbox', checked: true });
  const body = h('div'), status = h('span', { class: 'muted' });
  view.append(h('div', { class: 'card' }, h('div', { class: 'row', style: { marginBottom: '12px' } }, q, ip, sev, h('label', { class: 'pill' }, live, 'Live'), h('span', { class: 'spacer' }), status), body));
  async function load() {
    const p = new URLSearchParams({ limit: 500 });
    if (q.value) p.set('q', q.value);
    if (ip.value) p.set('ip', ip.value.trim());
    if (sev.value !== '') p.set('max_severity', sev.value);
    const [rows, st] = await Promise.all([api('/logs?' + p), me && me.sites ? null : api('/stats')]);
    status.textContent = !st ? 'Messages from the devices at your sites' : st.syslog.running ? `${num(st.syslog.received)} messages received since start` : 'Syslog receiver not running (see Settings → Syslog)';
    body.replaceChildren(rows.length ? logTable(rows) : empty('No log messages', 'Configure devices to send syslog to this server on UDP 514 (or the configured port).'));
  }
  let t;
  [q, ip].forEach((i) => i.addEventListener('input', () => { clearTimeout(t); t = setTimeout(load, 300); }));
  sev.addEventListener('change', load);
  every(5000, () => live.checked ? load() : null);
}

// ---------- tools ----------
function pingView(r) {
  const ok = r.replies.filter((x) => x != null);
  return h('div', {}, h('div', { class: 'row' }, r.replies.map((x) => h('span', { class: 'pill' }, h('span', { class: 'dot ' + (x == null ? 'down' : 'up') }), x == null ? 'timeout' : x.toFixed(1) + ' ms'))),
    h('div', { class: 'muted' }, `${ok.length}/${r.replies.length} answered via ${r.method.toUpperCase()}` + (ok.length ? `, avg ${(ok.reduce((a, b) => a + b, 0) / ok.length).toFixed(1)} ms` : '')));
}
function traceView(r) {
  return r.hops.length ? h('table', {}, h('tbody', {}, r.hops.map((x) => h('tr', {}, h('td', { class: 'num' }, x.ttl),
    h('td', { class: 'mono' }, x.address || '*'), h('td', { class: 'num muted' }, x.rtt_ms != null ? x.rtt_ms.toFixed(1) + ' ms' : ''))))) : h('div', { class: 'muted' }, 'No hops answered.');
}
async function runTool(out, fn) {
  out.replaceChildren(h('span', { class: 'muted' }, 'Running…'));
  try { out.replaceChildren(await fn()); } catch (e) { out.replaceChildren(h('span', { style: { color: 'var(--bad)' } }, e.message)); }
}
function deviceTools(d) {
  const out = h('div', { style: { marginTop: '8px' } });
  const post = (path, body) => api(path, { method: 'POST', body: JSON.stringify(body || {}) });
  return h('div', {}, h('div', { class: 'row' },
    d.ip && h('button', { onclick: () => runTool(out, async () => pingView(await post('/tools/ping', { ip: d.ip, count: 4 }))) }, 'Ping'),
    d.ip && h('button', { onclick: () => runTool(out, async () => traceView(await post('/tools/traceroute', { ip: d.ip }))) }, 'Traceroute'),
    d.ip && h('button', { onclick: () => runTool(out, async () => {
      const r = await post(`/devices/${d.id}/scan`, { range: 'top' });
      return h('div', {}, r.open_tcp_ports.length ? `Open: ${r.open_tcp_ports.map((p) => portName(p)).join(', ')}` : 'No open ports among the common ports.');
    }) }, 'Scan common ports'),
    d.ip && h('button', { onclick: () => runTool(out, async () => {
      const r = await post(`/devices/${d.id}/scan`, { range: '1-1024' });
      return h('div', {}, r.open_tcp_ports.length ? `Open: ${r.open_tcp_ports.map((p) => portName(p)).join(', ')}` : 'No open ports 1–1024.');
    }) }, 'Scan 1–1024'),
    d.mac && h('button', { onclick: () => runTool(out, async () => { const r = await post(`/devices/${d.id}/wake`); return h('div', {}, `Magic packet sent on ${r.sent} broadcast address(es).`); }) }, 'Wake (WoL)')), out);
}
async function tools() {
  const ip = h('input', { type: 'text', placeholder: 'IP address', style: { width: '220px' } });
  const out = h('div', { style: { marginTop: '12px' } });
  const post = (path, body) => api(path, { method: 'POST', body: JSON.stringify(body) });
  view.append(h('div', { class: 'card' }, h('h2', {}, 'Network diagnostics from this server'),
    h('div', { class: 'row' }, ip,
      h('button', { class: 'primary', onclick: () => runTool(out, async () => pingView(await post('/tools/ping', { ip: ip.value, count: 4 }))) }, 'Ping'),
      h('button', { onclick: () => runTool(out, async () => traceView(await post('/tools/traceroute', { ip: ip.value }))) }, 'Traceroute')),
    h('p', { class: 'muted' }, 'Ping uses ICMP where available, otherwise TCP. Port scans and Wake-on-LAN are in each device\'s panel.'), out),
    h('div', { style: { height: '16px' } }),
    h('div', { class: 'card' }, h('h2', {}, 'Integrations'),
      h('p', {}, 'Prometheus: scrape ', h('span', { class: 'mono' }, location.origin + '/metrics'), ' (send the API token as a bearer token if one is set).'),
      h('p', {}, 'REST API: ', h('span', { class: 'mono' }, location.origin + '/api/v1/…'), ' — see docs/API.md.')));
}

// ---------- reports ----------
async function reports() {
  const hoursSel = h('select', {}, [['24', 'Last 24 hours'], ['168', 'Last 7 days'], ['720', 'Last 30 days']].map(([v, t]) => h('option', { value: v }, t)));
  const out = h('div');
  view.append(h('div', { class: 'card' }, h('div', { class: 'row', style: { marginBottom: '12px' } }, hoursSel,
    h('span', { class: 'spacer' }),
    h('button', { onclick: () => download(`/reports/summary?format=html&hours=${hoursSel.value}`, 'ono-report.html').catch((e) => toast(e.message)), title: 'A self-contained page you can print, archive or forward' }, 'Download HTML'),
    h('button', { onclick: async () => {
      try { const r = await api('/reports/send', { method: 'POST', body: JSON.stringify({ hours: Number(hoursSel.value) }) }); toast(r.ok ? `Sent to ${r.sent} destination(s)` : r.errors.join('; ')); }
      catch (e) { toast(e.message); }
    }, title: 'Send now to the destinations enabled under Settings → Reports' }, 'Send now'),
    h('a', { href: '#/settings', class: 'muted' }, 'Schedule…')), out));
  const tile = (label, value, bad) => h('div', { class: 'card stat' }, h('div', { class: 'v', style: { color: bad ? 'var(--bad)' : '' } }, value), h('div', { class: 'l' }, label));
  const table = (heads, rows) => rows.length ? h('table', {}, h('thead', {}, h('tr', {}, heads.map((x) => h('th', {}, x)))), h('tbody', {}, rows))
    : h('div', { class: 'muted' }, 'None.');
  async function load() {
    out.replaceChildren(h('div', { class: 'muted' }, 'Building report…'));
    const r = await api('/reports/summary?hours=' + hoursSel.value);
    const i = r.inventory, e = r.events, t = r.traffic;
    const ctraffic = new Map((r.collector_traffic || []).map((x) => [x.collector_id, x.bytes]));
    const remoteBytes = [...ctraffic.values()].reduce((a, b) => a + b, 0);
    out.replaceChildren(
      h('div', { class: 'muted' }, `${when(r.from_ms)} – ${when(r.to_ms)}`),
      h('div', { class: 'grid cards', style: { margin: '12px 0' } },
        tile('devices', num(i.devices)), tile('down now', num(i.down), i.down > 0), tile('new devices', num(i.new_devices.length)),
        tile('critical events', num(e.critical), e.critical > 0), tile('warnings', num(e.warning)), tile('traffic', bytes(t.bytes)),
        (r.collectors || []).length > 0 && tile('remote traffic', bytes(remoteBytes))),
      h('div', { class: 'grid two' },
        h('div', {}, h('h3', {}, 'Availability'), table(['Device', 'Site', 'Uptime', 'Avg RTT'], r.availability.slice(0, 25).map((a) => h('tr', { class: 'click', onclick: () => showDevice(a.id) },
          h('td', {}, a.name), h('td', {}, a.site || ''), h('td', { class: 'num', style: { color: a.uptime < 99 ? 'var(--bad)' : '' } }, a.uptime.toFixed(2) + '%'),
          h('td', { class: 'num' }, a.avg_rtt_ms == null ? '–' : a.avg_rtt_ms.toFixed(1) + ' ms'))))),
        r.services.length > 0 && h('div', {}, h('h3', {}, 'Service checks'), table(['Check', 'Now', 'Uptime', 'Avg response'], r.services.slice(0, 25).map((x) => h('tr', {},
          h('td', {}, x.name, h('div', { class: 'muted' }, x.device || x.target)), h('td', {}, x.state === 'unknown' ? '–' : statusDot(x.state)),
          h('td', { class: 'num', style: { color: x.uptime != null && x.uptime < 99 ? 'var(--bad)' : '' } }, pct(x.uptime)),
          h('td', { class: 'num' }, x.avg_rtt_ms == null ? '–' : x.avg_rtt_ms.toFixed(0) + ' ms'))))),
        (r.collectors || []).length > 0 && h('div', {}, h('h3', {}, 'Remote collectors'), table(['Collector', 'State', 'Devices', 'Traffic', 'Last report'], r.collectors.map((c) => h('tr', {},
          h('td', {}, c.name), h('td', { style: { color: c.silent ? 'var(--bad)' : '' } }, c.last_seen_ms ? (c.silent ? 'silent' : 'reporting') : 'never reported'),
          h('td', { class: 'num' }, num(c.devices), c.down ? ` (${c.down} down)` : ''), h('td', { class: 'num' }, bytes(ctraffic.get(c.id) || 0)), h('td', { class: 'muted' }, c.last_seen_ms ? ago(c.last_seen_ms) : '–'))))),
        (r.compliance || []).some((c) => c.failing > 0) && h('div', {}, h('h3', {}, 'Compliance'), table(['Rule', 'Failing', 'Devices'], r.compliance.filter((c) => c.failing > 0).slice(0, 25).map((c) => h('tr', {},
          h('td', {}, c.name, h('div', { class: 'muted' }, c.severity)), h('td', { class: 'num', style: { color: 'var(--bad)' } }, num(c.failing)),
          h('td', { style: { wordBreak: 'break-word' } }, c.failing_names.join(', ')))))),
        r.config_backups.some((b) => b.failing || b.changes > 0) && h('div', {}, h('h3', {}, 'Configuration backups'), table(['Backup', 'Changes', 'Last fetch'], r.config_backups.filter((b) => b.failing || b.changes > 0).slice(0, 25).map((b) => h('tr', {},
          h('td', {}, b.name, h('div', { class: 'muted' }, b.device || '')), h('td', { class: 'num' }, num(b.changes)),
          h('td', { style: { color: b.failing ? 'var(--bad)' : '' } }, b.failing ? 'failing: ' + (b.last_detail || '') : (b.last_ms ? ago(b.last_ms) : '–')))))),
        h('div', {}, h('h3', {}, 'Down now'), table(['Device', 'Address', 'Last seen'], i.down_devices.slice(0, 25).map((d) => h('tr', { class: 'click', onclick: () => showDevice(d.id) },
          h('td', {}, d.name), h('td', { class: 'mono' }, d.ip || ''), h('td', { class: 'muted' }, ago(d.last_seen)))))),
        h('div', {}, h('h3', {}, 'New devices'), table(['Device', 'Address', 'Type', 'First seen'], i.new_devices.slice(0, 25).map((d) => h('tr', { class: 'click', onclick: () => showDevice(d.id) },
          h('td', {}, d.name), h('td', { class: 'mono' }, d.ip || ''), h('td', {}, kindPill(d.kind)), h('td', { class: 'muted' }, when(d.first_seen)))))),
        h('div', {}, h('h3', {}, 'Alerts'), table(['Time', 'Severity', 'Subject'], e.notable.slice(0, 25).map((x) => h('tr', {},
          h('td', { class: 'muted' }, when(x.ts)), h('td', {}, x.severity), h('td', {}, x.subject))))),
        h('div', {}, h('h3', {}, 'Top talkers'), topTable(t.top_talkers, { columns: [{ title: 'Address', get: (x) => endpoint(x.key, x.label) }], onclick: (x) => x.device_id && showDevice(x.device_id) })),
        h('div', {}, h('h3', {}, 'Top services'), topTable(t.top_ports, { columns: [{ title: 'Service', get: (x) => portName(x.port, x.protocol) }] }))),
      i.sites.some((x) => x.site) && h('div', {}, h('h3', {}, 'Sites'), table(['Site', 'Devices', 'Up', 'Down'], i.sites.map((x) => h('tr', { class: 'click', onclick: () => { location.hash = '#/devices?site=' + encodeURIComponent(x.site || ''); } },
        h('td', {}, x.site || '(no site)'), h('td', { class: 'num' }, x.devices), h('td', { class: 'num' }, x.up), h('td', { class: 'num' }, x.down))))));
  }
  hoursSel.addEventListener('change', () => load().catch((err) => toast(err.message)));
  await load();
}

function backupPanel(box) {
  box.style.display = 'block';
  const out = h('div', { class: 'help' });
  box.append(h('div', {},
    h('p', {}, 'Download a consistent copy of the database: inventory, sites and tags, events, logs, traffic history, accounts and the audit log. It is taken while ONO keeps running.'),
    h('p', { class: 'muted' }, 'The file contains password hashes and network details: store it like any other sensitive backup. Settings live in the config file, which is not included.'),
    h('div', { class: 'row' }, h('button', { class: 'primary', onclick: async () => {
      out.textContent = 'Preparing backup…';
      try { await download('/backup', 'ono-backup.db'); out.textContent = 'Backup downloaded.'; } catch (e) { out.textContent = e.message; }
    } }, 'Download backup'), out),
    h('h3', {}, 'From the command line'),
    h('pre', { class: 'mono' }, 'ono backup [file.db]      # safe while the service runs\nono restore file.db       # stop the service first; keeps the old database as .before-restore')));
}

// ---------- accounts ----------
async function accountsPanel(box) {
  box.style.display = 'block';
  const st = await (await fetch('/api/v1/auth/status')).json();
  const post = (path, body, method = 'POST') => api(path, { method, body: JSON.stringify(body || {}) });
  if (!st.accounts) {
    const u = h('input', { type: 'text', placeholder: 'admin', value: 'admin' }), p1 = h('input', { type: 'password', placeholder: 'Password (10+ characters)' });
    const msg = h('div', { class: 'muted' });
    box.append(h('h3', {}, 'Create the first administrator'),
      h('p', { class: 'muted' }, 'Without accounts, anyone who can reach this dashboard can use it (on this machine only, unless a token is set). After the first account exists, everyone signs in; you can add read-only viewers.'),
      h('div', { class: 'row' }, u, p1, h('button', { class: 'primary', onclick: async () => {
        const r = await fetch('/api/v1/auth/setup', { method: 'POST', headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: 'Bearer ' + token } : {}) }, body: JSON.stringify({ username: u.value, password: p1.value }) });
        const b = await r.json().catch(() => ({}));
        if (r.ok) { me = null; toast('Administrator created; you are signed in.'); route(); } else msg.textContent = b.error || r.statusText;
      } }, 'Create')), msg);
    return;
  }
  const users = h('div'), tokens = h('div'), audit = h('div'), newTok = h('div');
  box.append(h('h3', {}, 'Users'), users, h('h3', {}, 'API tokens'), h('p', { class: 'muted' }, 'For scripts and Prometheus: send "Authorization: Bearer <token>". A token has its owner\'s role.'), newTok, tokens, h('h3', {}, 'Audit log'), audit);
  async function load() {
    try {
      const list = await api('/users');
      const nu = h('input', { type: 'text', placeholder: 'new user' }), np = h('input', { type: 'password', placeholder: 'password' });
      const nr = h('select', {}, h('option', { value: 'viewer' }, 'viewer'), h('option', { value: 'admin' }, 'admin'));
      users.replaceChildren(h('table', {}, h('thead', {}, h('tr', {}, ['User', 'Role', 'Sites', 'Last sign-in', ''].map((t) => h('th', {}, t)))),
        h('tbody', {}, list.map((u) => h('tr', { class: u.disabled ? 'acked' : '' }, h('td', {}, u.username, u.disabled ? ' (disabled)' : '', u.sso ? h('span', { class: 'pill tag', title: u.windows ? "Signs in with Windows (Kerberos); the role is set from the Windows groups at each sign-in" : u.directory ? "Signs in with a directory (LDAP) account; the role is set from the directory's groups at each sign-in" : "Signs in with single sign-on; the role is set from the provider's groups at each sign-in", style: { marginLeft: '6px' } }, u.windows ? 'Windows' : u.directory ? 'Directory' : 'SSO') : ''),
          h('td', {}, h('select', { onchange: async (e) => { try { await post('/users/' + u.id, { role: e.target.value }, 'PATCH'); toast('Role changed'); } catch (x) { toast(x.message); load(); } } },
            ['admin', 'viewer'].map((r) => h('option', { value: r, selected: r === u.role }, r)))),
          h('td', {}, h('button', { title: 'Limit this user to some sites', onclick: () => userSites(u, load) }, u.sites ? u.sites.join(' · ') : 'All sites')),
          h('td', { class: 'muted' }, ago(u.last_login_ms)),
          h('td', {}, h('button', { onclick: async () => { const pw = prompt(`New password for ${u.username} (10+ characters)`); if (pw) { try { await post('/users/' + u.id, { password: pw }, 'PATCH'); toast('Password set'); } catch (x) { toast(x.message); } } } }, 'Reset password'), ' ',
            h('button', { onclick: async () => { try { await post('/users/' + u.id, { disabled: !u.disabled }, 'PATCH'); load(); } catch (x) { toast(x.message); } } }, u.disabled ? 'Enable' : 'Disable'), ' ',
            h('button', { class: 'danger', onclick: async () => { if (confirm(`Delete ${u.username}?`)) { try { await api('/users/' + u.id, { method: 'DELETE' }); load(); } catch (x) { toast(x.message); } } } }, 'Delete')))))),
        h('div', { class: 'row', style: { marginTop: '8px' } }, nu, np, nr, h('button', { onclick: async () => { try { await post('/users', { username: nu.value, password: np.value, role: nr.value }); load(); } catch (x) { toast(x.message); } } }, 'Add user')));
      const log = await api('/audit?limit=100');
      audit.replaceChildren(log.length ? h('table', {}, h('tbody', {}, log.map((a) => h('tr', {}, h('td', { class: 'muted', title: when(a.ts) }, ago(a.ts)), h('td', {}, a.actor), h('td', {}, a.action), h('td', { class: 'muted' }, a.detail, a.source_ip ? ` (${a.source_ip})` : '')))))
        : h('div', { class: 'muted' }, 'Nothing recorded yet.'));
    } catch (x) { users.replaceChildren(h('div', { class: 'muted' }, x.message)); }
    const toks = await api('/auth/tokens?all=true').catch(() => []);
    const tn = h('input', { type: 'text', placeholder: 'token name, e.g. prometheus' });
    tokens.replaceChildren(h('div', { class: 'row' }, tn, h('button', { onclick: async () => {
      try { const t = await post('/auth/tokens', { name: tn.value }); newTok.replaceChildren(h('div', { class: 'card', style: { borderColor: 'var(--warn)' } }, 'Copy this token now; it is not shown again: ', h('span', { class: 'mono' }, t.token))); load(); } catch (x) { toast(x.message); }
    } }, 'Create token')),
      toks.length ? h('table', {}, h('tbody', {}, toks.map((t) => h('tr', {}, h('td', {}, t.name), h('td', { class: 'mono muted' }, t.prefix + '…'), h('td', {}, t.username), h('td', { class: 'muted' }, 'used ' + ago(t.last_used_ms)),
        h('td', {}, h('button', { class: 'danger', onclick: async () => { await api('/auth/tokens/' + t.id, { method: 'DELETE' }); load(); } }, 'Revoke')))))) : h('div', { class: 'muted' }, 'No API tokens.'));
  }
  load();
}

async function userSites(u, done) {
  const { sites } = await api('/sites').catch(() => ({ sites: [] }));
  const known = sites.map((x) => x.site).filter(Boolean);
  for (const s of u.sites || []) if (!known.some((k) => k.toLowerCase() === s.toLowerCase())) known.push(s);
  const chosen = new Set((u.sites || []).map((s) => s.toLowerCase()));
  const m = $('#modal');
  const all = h('input', { type: 'checkbox', checked: !u.sites });
  const boxes = known.map((s) => [s, h('input', { type: 'checkbox', checked: chosen.has(s.toLowerCase()) })]);
  const extra = h('input', { type: 'text', placeholder: 'another site name (exactly as on devices)' });
  const out = h('div', { class: 'muted', style: { minHeight: '1.4em' } });
  const sync = () => boxes.forEach(([, b]) => { b.disabled = all.checked; });
  all.addEventListener('change', sync); sync();
  m.replaceChildren(h('div', { class: 'box', style: { width: 'min(520px, 94vw)' } }, h('h2', {}, `Sites for ${u.username}`),
    h('p', { class: 'muted' }, 'A site-limited user sees only devices at these sites, with their events, logs, traffic, checks, backups and compliance results. Settings, accounts, discovery, exporters and reports stay with administrators of all sites; a limited administrator can edit their own devices and run their checks and backups, but not create backup jobs or service checks.'),
    h('label', { class: 'row' }, all, h('b', {}, 'All sites (no limit)')),
    h('div', { style: { margin: '8px 0 8px 18px' } }, boxes.length ? boxes.map(([s, b]) => h('label', { class: 'row' }, b, s)) : h('div', { class: 'muted' }, 'No sites yet: set a site on devices first, or type one below.')),
    h('div', { style: { marginLeft: '18px' } }, extra), out,
    h('div', { class: 'row', style: { marginTop: '12px' } }, h('span', { class: 'spacer' }),
      h('button', { onclick: () => { m.hidden = true; } }, 'Cancel'),
      h('button', { class: 'primary', onclick: async () => {
        let list = null;
        if (!all.checked) {
          list = boxes.filter(([, b]) => b.checked).map(([s]) => s);
          if (extra.value.trim()) list.push(extra.value.trim());
          if (!list.length) { out.textContent = 'Choose at least one site, or All sites.'; return; }
        }
        try { await api('/users/' + u.id, { method: 'PATCH', body: JSON.stringify({ sites: list }) }); m.hidden = true; toast(list ? `${u.username}: ${list.join(' · ')}` : `${u.username}: all sites`); done(); }
        catch (e) { out.textContent = e.message; out.style.color = 'var(--bad)'; }
      } }, 'Save'))));
  m.hidden = false;
}

// ---------- Service checks ----------
const CHECK_KINDS = { http: 'Web page (HTTP/HTTPS)', tcp: 'TCP port', tls: 'TLS certificate', dns: 'DNS name' };
const pct = (v) => v == null ? '–' : v.toFixed(v === 100 ? 0 : 2) + '%';
const canEdit = () => !me || me.role !== 'viewer';
// Creating backup jobs, service checks and compliance rules needs an
// administrator of all sites (the API refuses site-limited accounts).
const canManage = () => canEdit() && !(me && me.sites);
function certDays(ms) {
  if (!ms) return '';
  const d = Math.floor((ms - Date.now()) / 86400000);
  return d < 0 ? `certificate expired ${-d} days ago` : `certificate: ${d} days left`;
}
function checkState(c) {
  if (c.state === 'unknown') return h('span', { class: 'muted' }, c.enabled ? 'Not checked yet' : 'Paused');
  return h('span', { class: 'pill' }, statusDot(c.state), c.state === 'up' ? 'Up' : 'Down');
}
function checkActions(c, reload) {
  return canEdit() && [
    h('button', { onclick: async () => {
      try { const r = await api(`/services/${c.id}/run`, { method: 'POST', body: '{}' }); toast((r.result.ok ? '✓ ' : '✗ ') + r.result.detail); reload(); } catch (e) { toast(e.message); }
    }, title: 'Run now' }, '▶'), canManage() && [' ',
    h('button', { onclick: () => checkForm(c, reload), title: 'Edit' }, '✎')]];
}
function checkResult(c) {
  return [h('div', { style: { color: c.last_ok === false ? 'var(--bad)' : '' } }, c.last_detail || '–'),
    c.last_ms && h('div', { class: 'muted' }, ago(c.last_ms)),
    c.cert_expires_ms && h('div', { class: 'muted', style: { color: c.cert_expires_ms - Date.now() < 14 * 86400000 ? 'var(--warn)' : '' } }, '🔒 ' + certDays(c.cert_expires_ms))];
}
// `compact`: for the device drawer (no device column, fewer cells).
function checkTable(list, reload, compact = false) {
  if (!list.length) return empty('No service checks yet', 'Add one to watch a web page, a port, a certificate or a DNS name.');
  if (compact) {
    return h('table', {}, h('tbody', {}, list.map((c) => h('tr', { class: c.enabled ? '' : 'acked' },
      h('td', {}, checkState(c)),
      h('td', {}, h('div', {}, c.name), h('div', { class: 'muted' }, `${CHECK_KINDS[c.kind] || c.kind} · uptime ${pct(c.uptime_24h)} (24 h)`)),
      h('td', { style: { wordBreak: 'break-word' } }, ...checkResult(c)),
      h('td', { style: { whiteSpace: 'nowrap' } }, checkActions(c, reload))))));
  }
  return h('div', { style: { overflowX: 'auto' } }, h('table', {}, h('thead', {}, h('tr', {}, ['', 'Check', 'Last result', 'Response', 'Uptime', ''].map((t) => h('th', {}, t)))),
    h('tbody', {}, list.map((c) => h('tr', { class: c.enabled ? '' : 'acked' },
      h('td', {}, checkState(c)),
      h('td', {}, h('div', {}, c.name, c.device_id && [h('span', { class: 'muted' }, ' on '),
          h('a', { href: '#', onclick: (e) => { e.preventDefault(); showDevice(c.device_id); } }, c.device_name || 'device')]),
        h('div', { class: 'muted mono', style: { wordBreak: 'break-all' } }, `${CHECK_KINDS[c.kind] || c.kind} · ${c.target}`)),
      h('td', {}, ...checkResult(c)),
      h('td', { class: 'num' }, c.last_ok && c.last_rtt_ms != null ? c.last_rtt_ms + ' ms' : '–'),
      h('td', { class: 'num', style: { whiteSpace: 'nowrap' }, title: 'last 24 hours · last 7 days' }, pct(c.uptime_24h), h('div', { class: 'muted' }, pct(c.uptime_7d) + ' (7 d)')),
      h('td', { style: { whiteSpace: 'nowrap' } }, checkActions(c, reload)))))));
}
async function services() {
  const body = h('div');
  const filter = h('select', {}, [['', 'All checks'], ['down', 'Failing'], ...Object.entries(CHECK_KINDS)].map(([v, t]) => h('option', { value: v }, t)));
  view.append(h('div', { class: 'card' }, h('div', { class: 'row', style: { marginBottom: '12px' } }, filter,
    h('span', { class: 'muted' }, 'Checks run from this computer. Failures become events and alerts like a device going down.'),
    h('span', { class: 'spacer' }), canManage() && h('button', { class: 'primary', onclick: () => checkForm(null, load) }, 'Add check')), body));
  async function load() {
    const list = await api('/services');
    const f = filter.value;
    body.replaceChildren(checkTable(list.filter((c) => !f || (f === 'down' ? c.state === 'down' : c.kind === f)), load));
  }
  filter.addEventListener('change', load);
  every(15000, load);
}
function checkForm(c, done, preset = {}) {
  const v = c ? { ...c, options: { ...c.options } }
    : { name: '', kind: 'http', target: '', interval_s: 60, timeout_ms: 5000, fail_threshold: 2, enabled: true, device_id: null, options: {}, ...preset };
  const m = $('#modal');
  const fields = h('div', { class: 'form' });
  const out = h('div', { class: 'muted', style: { minHeight: '1.4em', marginTop: '8px' } });
  const input = (key, attrs = {}, obj = v) => h('input', { type: 'text', value: obj[key] ?? '', ...attrs,
    oninput: (e) => { obj[key] = attrs.type === 'number' ? Number(e.target.value) : e.target.value; } });
  const check = (key, obj = v.options) => h('input', { type: 'checkbox', checked: !!obj[key], onchange: (e) => (obj[key] = e.target.checked) });
  const list = (key, obj = v.options, nums = false) => h('input', { type: 'text', value: (obj[key] || []).join(', '),
    oninput: (e) => { const p = e.target.value.split(/[\s,]+/).filter(Boolean); obj[key] = nums ? p.map(Number) : p; } });
  const select = (key, choices, obj = v.options) => h('select', { onchange: (e) => (obj[key] = e.target.value) },
    choices.map((x) => h('option', { value: x, selected: (obj[key] || choices[0]) === x }, x)));
  const row = (label, el, help) => [h('label', {}, label), el, help ? h('div', { class: 'help' }, help) : null].filter(Boolean);
  const kind = h('select', { onchange: (e) => { v.kind = e.target.value; v.options = {}; draw(); } },
    Object.entries(CHECK_KINDS).map(([k, t]) => h('option', { value: k, selected: k === v.kind }, t)));
  const placeholder = { http: 'https://nas.lan/ or http://192.168.1.10:8080/health', tcp: '192.168.1.10:22', tls: 'mail.example.com or 192.168.1.10:8443', dns: 'www.example.com' };
  const targetHelp = { http: 'The page to load; redirects are followed (up to 5)', tcp: 'host:port that must accept a connection',
    tls: 'host[:port]; port 443 if omitted', dns: 'The name that must resolve' };
  function draw() {
    const o = v.options;
    const specific = {
      http: [row('Expected status', list('expect_status', o, true), 'Blank = any 2xx or 3xx'),
        row('Page must contain', input('keyword', { placeholder: 'text that appears when the service works' }, o)),
        row('Method', select('method', ['GET', 'HEAD'])),
        row('Accept untrusted certificate', check('insecure'), 'For self-signed or private-CA HTTPS')],
      tcp: [],
      tls: [row('Warn before expiry (days)', input('warn_days', { type: 'number', min: 0, max: 365, placeholder: '14' }, o)),
        row('Accept untrusted certificate', check('insecure'), 'Still checks and warns before it expires')],
      dns: [row('DNS server', input('server', { placeholder: "blank = this computer's resolver" }, o), 'e.g. 192.168.1.1 to check your router or Pi-hole'),
        row('Record', select('record', ['A', 'AAAA'])),
        row('Expected addresses', list('expect'), 'Blank = any answer')],
    }[v.kind];
    fields.replaceChildren(...row('Type', kind), ...row('Name', input('name', { placeholder: 'e.g. NAS web interface' })),
      ...row('Target', input('target', { placeholder: placeholder[v.kind] }), targetHelp[v.kind]), ...specific.flat(),
      ...row('Check every (seconds)', input('interval_s', { type: 'number', min: 30 })),
      ...row('Timeout (ms)', input('timeout_ms', { type: 'number', min: 200 })),
      ...row('Failures before alerting', input('fail_threshold', { type: 'number', min: 1, max: 20 })),
      ...row('Enabled', check('enabled', v)));
  }
  draw();
  const body = () => {
    const opts = Object.fromEntries(Object.entries(v.options).filter(([, x]) => x !== '' && x != null && !(Array.isArray(x) && !x.length)));
    if (opts.warn_days !== undefined) opts.warn_days = Number(opts.warn_days);
    return JSON.stringify({ name: (v.name || '').trim() || v.target, kind: v.kind, target: v.target, interval_s: v.interval_s, timeout_ms: v.timeout_ms,
      fail_threshold: v.fail_threshold, enabled: v.enabled, device_id: v.device_id, options: opts });
  };
  const say = (text, ok) => { out.textContent = text; out.style.color = ok == null ? '' : ok ? 'var(--accent-2)' : 'var(--bad)'; };
  const close = () => { m.hidden = true; if (done) done(); };
  m.replaceChildren(h('div', { class: 'box', style: { width: 'min(660px, 94vw)' } }, h('h2', {}, c ? 'Edit service check' : 'Add a service check'), fields, out,
    h('div', { class: 'row', style: { marginTop: '12px' } },
      c && h('button', { class: 'danger', onclick: async () => { if (confirm(`Delete the check "${c.name}"?`)) { try { await api('/services/' + c.id, { method: 'DELETE' }); close(); } catch (e) { say(e.message, false); } } } }, 'Delete'),
      h('span', { class: 'spacer' }),
      h('button', { onclick: async () => {
        say('Testing…');
        try { const r = await api('/services/test', { method: 'POST', body: body() }); say((r.ok ? '✓ ' : '✗ ') + r.detail + (r.rtt_ms != null ? ` (${r.rtt_ms} ms)` : ''), r.ok); }
        catch (e) { say(e.message, false); }
      } }, 'Test'),
      h('button', { onclick: () => { m.hidden = true; } }, 'Cancel'),
      h('button', { class: 'primary', onclick: async () => {
        try { await api(c ? '/services/' + c.id : '/services', { method: c ? 'PUT' : 'POST', body: body() }); toast('Saved'); close(); }
        catch (e) { say(e.message, false); }
      } }, 'Save'))));
  m.hidden = false;
}
function deviceChecks(d) {
  const box = h('div', {}, h('span', { class: 'muted' }, 'Loading…'));
  const load = async () => {
    const list = await api('/services?device=' + d.id).catch(() => []);
    const ip = d.ip || (d.addresses || [])[0]?.ip || '';
    const guess = ip ? ((d.open_ports || []).includes(443) ? `https://${ip}/` : (d.open_ports || []).includes(80) ? `http://${ip}/` : '') : '';
    fill(box, list.length ? checkTable(list, load, true) : h('div', { class: 'muted' }, 'No service checks for this device.'),
      canManage() && h('div', { class: 'row', style: { marginTop: '6px' } },
        h('button', { onclick: () => checkForm(null, load, { device_id: d.id, target: guess }) }, 'Add a check')));
  };
  load();
  return box;
}

// ---------- configuration backups ----------
function backupState(j) {
  if (!j.enabled) return h('span', { class: 'muted' }, 'Paused');
  if (j.last_ok == null) return h('span', { class: 'muted' }, 'Not run yet');
  return h('span', { class: 'pill' }, statusDot(j.failing ? 'down' : 'up'), j.failing ? 'Failing' : 'OK');
}
function backupActions(j, reload) {
  return [h('button', { onclick: () => versionsDialog(j), title: 'Versions and changes' }, `${j.versions} version${j.versions === 1 ? '' : 's'}`),
    canEdit() && [' ', h('button', { onclick: async (e) => {
      const b = e.currentTarget; b.disabled = true; b.textContent = '…';
      try {
        const r = await api(`/config-backups/${j.id}/run`, { method: 'POST', body: '{}' });
        toast(r.result.ok ? (r.result.changed ? (r.result.first ? '✓ First version stored' : '✓ Changed: new version stored') : '✓ Unchanged') : '✗ ' + (r.job?.last_detail || 'failed'));
      } catch (err) { toast(err.message); }
      reload();
    }, title: 'Back up now' }, '▶'), canManage() && [' ', h('button', { onclick: () => backupForm(j, reload), title: 'Edit' }, '✎')]]];
}
function backupTable(jobs, reload, compact = false) {
  if (!jobs.length) return empty('No configuration backups yet', 'Add one to keep every version of a router, switch or firewall configuration and see what changed.');
  const result = (j) => [h('div', { style: { color: j.last_ok === false ? 'var(--bad)' : '' } }, j.last_detail || '–'),
    j.last_ms && h('div', { class: 'muted' }, ago(j.last_ms))];
  if (compact) {
    return h('table', {}, h('tbody', {}, jobs.map((j) => h('tr', { class: j.enabled ? '' : 'acked' },
      h('td', {}, backupState(j)),
      h('td', {}, h('div', {}, j.name), h('div', { class: 'muted' }, j.last_change_ms ? 'changed ' + ago(j.last_change_ms) : j.profile)),
      h('td', { style: { wordBreak: 'break-word' } }, ...result(j)),
      h('td', { style: { whiteSpace: 'nowrap' } }, backupActions(j, reload))))));
  }
  return h('div', { style: { overflowX: 'auto' } }, h('table', {}, h('thead', {}, h('tr', {}, ['', 'Backup', 'Last fetch', 'Last change', ''].map((t) => h('th', {}, t)))),
    h('tbody', {}, jobs.map((j) => h('tr', { class: j.enabled ? '' : 'acked' },
      h('td', {}, backupState(j)),
      h('td', {}, h('div', {}, j.name, j.device_id && [h('span', { class: 'muted' }, ' on '),
          h('a', { href: '#', onclick: (e) => { e.preventDefault(); showDevice(j.device_id); } }, j.device_name || 'device')]),
        h('div', { class: 'muted mono', style: { wordBreak: 'break-all' } }, `${j.profile} · ${j.target}`)),
      h('td', {}, ...result(j)),
      h('td', { style: { whiteSpace: 'nowrap' } }, j.last_change_ms ? [h('div', {}, ago(j.last_change_ms)), h('div', { class: 'muted' }, `every ${j.interval_hours} h`)] : '–'),
      h('td', { style: { whiteSpace: 'nowrap' } }, backupActions(j, reload)))))));
}
async function backups() {
  const body = h('div'), note = h('div');
  const filter = h('select', {}, [['', 'All backups'], ['failing', 'Failing'], ['changed', 'Changed in the last 7 days']].map(([v, t]) => h('option', { value: v }, t)));
  let profiles = [];
  view.append(h('div', { class: 'card' }, h('div', { class: 'row', style: { marginBottom: '12px' } }, filter,
    h('span', { class: 'muted' }, 'Configurations are fetched from this computer and kept whenever they change.'),
    h('span', { class: 'spacer' }), canManage() && h('button', { class: 'primary', onclick: () => backupForm(null, load, {}, profiles) }, 'Add backup')), note, body));
  async function load() {
    const r = await api('/config-backups');
    profiles = r.profiles;
    note.replaceChildren(...[
      !r.enabled && h('div', { class: 'help', style: { marginBottom: '8px' } }, 'Scheduled backups are switched off (Settings → Config backups); ▶ still backs up now.'),
      !r.profiles.length && h('div', { class: 'help', style: { marginBottom: '8px' } }, 'No backup profiles yet. Add one to the config file under [[backups.profiles]] (login, SSH key or OPNsense API key); see docs/BACKUPS.md.')].filter(Boolean));
    const f = filter.value, week = Date.now() - 7 * 86400000;
    body.replaceChildren(backupTable(r.jobs.filter((j) => !f || (f === 'failing' ? j.failing : (j.last_change_ms || 0) >= week && j.versions > 1)), load));
  }
  filter.addEventListener('change', load);
  every(30000, load);
}
async function backupForm(j, done, preset = {}, profiles = null) {
  if (!profiles) profiles = (await api('/config-backups').catch(() => ({ profiles: [] }))).profiles;
  const v = j ? { ...j } : { name: '', profile: profiles[0]?.name || '', target: '', interval_hours: 24, enabled: true, device_id: null, ...preset };
  const m = $('#modal');
  const fields = h('div', { class: 'form' });
  const out = h('div', { class: 'muted', style: { minHeight: '1.4em', marginTop: '8px' } });
  const input = (key, attrs = {}) => h('input', { type: 'text', value: v[key] ?? '', ...attrs,
    oninput: (e) => { v[key] = attrs.type === 'number' ? Number(e.target.value) : e.target.value; } });
  const row = (label, el, help) => [h('label', {}, label), el, help ? h('div', { class: 'help' }, help) : null].filter(Boolean);
  const kindOf = () => profiles.find((p) => p.name === v.profile)?.kind || '';
  const placeholder = { ssh: '192.168.1.2 or switch.lan:2222', opnsense: 'firewall.lan or https://192.168.1.1:8443', http: 'https://nas.lan/backup/config', 'opnsense-local': '' };
  const targetHelp = { ssh: 'host[:port]; the profile decides the login and the command', opnsense: 'The firewall web interface address', http: 'The URL that returns the configuration (no credentials in the URL)' };
  function draw() {
    const kind = kindOf();
    const prof = h('select', { onchange: (e) => { v.profile = e.target.value; draw(); } },
      profiles.map((p) => h('option', { value: p.name, selected: p.name === v.profile }, `${p.name} (${p.label || p.kind}${p.session === 'shell' ? (p.enable ? ', interactive, enable' : ', interactive') : ''})`)));
    fields.replaceChildren(
      ...row('Profile', profiles.length ? prof : h('span', { class: 'muted' }, 'No profiles: add [[backups.profiles]] to the config file'), 'Login and device type, from the config file'),
      ...row('Name', input('name', { placeholder: 'e.g. core-sw running-config' })),
      ...(kind === 'opnsense-local' ? row('Target', h('span', { class: 'muted' }, 'This machine: /conf/config.xml')) : row('Target', input('target', { placeholder: placeholder[kind] || '' }), targetHelp[kind])),
      ...row('Back up every (hours)', input('interval_hours', { type: 'number', min: 1, max: 720 }), 'A failed fetch is retried after an hour'),
      ...row('Enabled', h('input', { type: 'checkbox', checked: !!v.enabled, onchange: (e) => (v.enabled = e.target.checked) })));
  }
  draw();
  const say = (text, ok) => { out.textContent = text; out.style.color = ok == null ? '' : ok ? 'var(--accent-2)' : 'var(--bad)'; };
  const close = () => { m.hidden = true; if (done) done(); };
  const body = () => JSON.stringify({ name: (v.name || '').trim() || v.target || v.profile, profile: v.profile, target: v.target || '', interval_hours: v.interval_hours, enabled: v.enabled, device_id: v.device_id });
  m.replaceChildren(h('div', { class: 'box', style: { width: 'min(620px, 94vw)' } }, h('h2', {}, j ? 'Edit configuration backup' : 'Add a configuration backup'), fields, out,
    h('div', { class: 'row', style: { marginTop: '12px' } },
      j && h('button', { class: 'danger', onclick: async () => { if (confirm(`Delete "${j.name}" and all ${j.versions} stored versions?`)) { try { await api('/config-backups/' + j.id, { method: 'DELETE' }); close(); } catch (e) { say(e.message, false); } } } }, 'Delete'),
      h('span', { class: 'spacer' }),
      h('button', { onclick: () => { m.hidden = true; } }, 'Cancel'),
      h('button', { class: 'primary', onclick: async () => {
        try { await api(j ? '/config-backups/' + j.id : '/config-backups', { method: j ? 'PUT' : 'POST', body: body() }); toast('Saved. Use ▶ to back up now.'); close(); }
        catch (e) { say(e.message, false); }
      } }, 'Save'))));
  m.hidden = false;
}
function diffView(d) {
  if (!d.hunks.length) return h('div', { class: 'muted' }, d.from ? 'No differences.' : 'Empty.');
  return h('div', { class: 'diff mono' }, d.hunks.map((hk) => [
    h('div', { class: 'diff-hunk' }, `@@ -${hk.old_start},${hk.old_len} +${hk.new_start},${hk.new_len} @@`),
    hk.lines.map(([op, t]) => h('div', { class: op === '+' ? 'diff-add' : op === '-' ? 'diff-del' : '' }, op + ' ' + t))]));
}
async function versionsDialog(j) {
  const m = $('#modal');
  const list = h('div', {}, h('span', { class: 'muted' }, 'Loading…'));
  const pane = h('div', { style: { marginTop: '12px' } });
  m.replaceChildren(h('div', { class: 'box', style: { width: 'min(980px, 96vw)', maxHeight: '90vh', overflow: 'auto' } },
    h('div', { class: 'row' }, h('h2', { style: { margin: 0 } }, j.name), h('span', { class: 'muted' }, `${j.profile} · ${j.target}`), h('span', { class: 'spacer' }),
      h('button', { onclick: () => { m.hidden = true; } }, 'Close')),
    list, pane));
  m.hidden = false;
  const { versions } = await api(`/config-backups/${j.id}/versions`);
  if (!versions.length) { list.replaceChildren(h('div', { class: 'muted', style: { marginTop: '8px' } }, 'No versions yet: nothing has been fetched successfully.')); return; }
  const admin = canEdit();
  const label = (v) => `${when(v.taken_ms)}${v.added != null ? ` (+${v.added} −${v.removed})` : ' (first)'}`;
  const showDiff = async (to, from) => {
    pane.replaceChildren(h('span', { class: 'muted' }, 'Loading…'));
    try {
      const d = await api(`/config-backups/versions/${to}/diff${from ? '?against=' + from : ''}`);
      pane.replaceChildren(h('div', { class: 'row', style: { marginBottom: '6px' } },
        h('b', {}, d.from ? `Changes from ${when(d.from.taken_ms)} to ${when(d.to.taken_ms)}` : `First version, ${when(d.to.taken_ms)}`),
        h('span', { style: { color: 'var(--accent-2)' } }, `+${d.added}`), h('span', { style: { color: 'var(--bad)' } }, `−${d.removed}`),
        d.approximate && h('span', { class: 'muted' }, '(many changes: shown as removed and re-added)')), diffView(d));
    } catch (e) { pane.replaceChildren(h('div', { style: { color: 'var(--bad)' } }, e.message)); }
  };
  const showText = async (id) => {
    pane.replaceChildren(h('span', { class: 'muted' }, 'Loading…'));
    try {
      const r = await api(`/config-backups/versions/${id}`);
      pane.replaceChildren(h('div', { class: 'muted', style: { marginBottom: '6px' } }, `${r.version.lines} lines, ${bytes(r.version.size)}, fetched ${when(r.version.taken_ms)}, last seen ${ago(r.version.last_seen_ms)}`),
        h('pre', { class: 'diff mono' }, r.text));
    } catch (e) { pane.replaceChildren(h('div', { style: { color: 'var(--bad)' } }, e.message)); }
  };
  const a = h('select', {}, versions.map((v, i) => h('option', { value: v.id, selected: i === 1 }, label(v))));
  const b = h('select', {}, versions.map((v, i) => h('option', { value: v.id, selected: i === 0 }, label(v))));
  fill(list,
    h('table', { style: { marginTop: '8px' } }, h('thead', {}, h('tr', {}, ['Fetched', 'Last seen', 'Lines', 'Change', ''].map((t) => h('th', {}, t)))),
      h('tbody', {}, versions.map((v) => h('tr', {},
        h('td', {}, when(v.taken_ms)), h('td', { class: 'muted' }, ago(v.last_seen_ms)), h('td', { class: 'num' }, num(v.lines)),
        h('td', {}, v.added == null ? h('span', { class: 'muted' }, 'first') : [h('span', { style: { color: 'var(--accent-2)' } }, `+${v.added}`), ' ', h('span', { style: { color: 'var(--bad)' } }, `−${v.removed}`)]),
        h('td', { style: { whiteSpace: 'nowrap' } }, admin ? [
          h('button', { onclick: () => showDiff(v.id) }, 'Changes'), ' ',
          h('button', { onclick: () => showText(v.id) }, 'View'), ' ',
          h('button', { onclick: () => download(`/config-backups/versions/${v.id}?download=true`, 'config.txt').catch((e) => toast(e.message)), title: 'Download as a text file' }, '⇩')]
          : h('span', { class: 'muted' }, 'administrators only')))))),
    admin && versions.length > 1 && h('div', { class: 'row', style: { marginTop: '10px' } }, 'Compare', a, 'with', b,
      h('button', { onclick: () => showDiff(b.value, a.value) }, 'Show differences')));
  if (admin) showDiff(versions[0].id);
}
function deviceBackups(d) {
  const box = h('div', {}, h('span', { class: 'muted' }, 'Loading…'));
  const load = async () => {
    const r = await api('/config-backups?device=' + d.id).catch(() => ({ jobs: [], profiles: [] }));
    const ip = d.ip || (d.addresses || [])[0]?.ip || '';
    fill(box, r.jobs.length ? backupTable(r.jobs, load, true) : h('div', { class: 'muted' }, 'No configuration backups for this device.'),
      canManage() && r.profiles.length > 0 && h('div', { class: 'row', style: { marginTop: '6px' } },
        h('button', { onclick: () => backupForm(null, load, { device_id: d.id, target: ip, name: `${d.label || d.sys_name || d.hostname || ip} config` }, r.profiles) }, 'Back up its configuration')));
  };
  load();
  return box;
}

// ---------- compliance ----------
const postJson = (path, body) => api(path, { method: 'POST', body: JSON.stringify(body || {}) });
const SEVERITY_COLOR = { critical: 'var(--bad)', warning: 'var(--warn, #c80)', info: 'var(--muted, #888)' };
function severityPill(sev) {
  return h('span', { class: 'pill', style: { color: SEVERITY_COLOR[sev] || '' } }, sev);
}
function ruleSummary(r) {
  const pats = r.patterns.join('  |  ');
  const what = r.kind === 'require' ? (r.block ? 'each block needs' : 'needs a line') : (r.block ? 'no block may have' : 'no line may be');
  return [h('span', { class: 'muted' }, r.block ? `In "${r.block}"${r.unless.length ? ` (unless ${r.unless.join(' | ')})` : ''}: ${what} ` : `${what} `), h('span', { class: 'mono' }, pats)];
}
function ruleScope(r) {
  const parts = [r.scope_profile && `profile ${r.scope_profile}`, r.scope_site && `site ${r.scope_site}`, r.scope_tag && `tag ${r.scope_tag}`, r.scope_name && `name ${r.scope_name}`].filter(Boolean);
  return parts.length ? parts.join(', ') : 'all backups';
}
function complianceState(x) {
  return h('span', { class: 'pill' }, statusDot(x.ok ? 'up' : 'down'), x.ok ? 'Pass' : 'Fail');
}
function findingsView(x, shown) {
  if (x.ok) return h('span', { class: 'muted' }, 'passes');
  if (!shown) return h('span', { class: 'muted' }, x.total ? `${x.total} offending line${x.total === 1 ? '' : 's'} (administrators see them)` : 'no line matches');
  if (!x.findings.length) return h('span', { class: 'muted' }, 'no line matches');
  return h('div', {}, h('div', { class: 'diff mono' }, x.findings.map((f) => h('div', { class: 'diff-del' }, `${String(f.line).padStart(5)}  ${f.text}`))),
    x.total > x.findings.length && h('div', { class: 'muted' }, `and ${x.total - x.findings.length} more`));
}
async function compliance() {
  const body = h('div'), note = h('div');
  const filter = h('select', {}, [['', 'All rules'], ['failing', 'Rules with failures'], ['disabled', 'Disabled rules']].map(([v, t]) => h('option', { value: v }, t)));
  let data = { rules: [], templates: [] };
  view.append(h('div', { class: 'card' }, h('div', { class: 'row', style: { marginBottom: '12px' } }, filter,
    h('span', { class: 'muted' }, 'Rules are checked against the newest stored configuration of each backup, whenever it changes.'),
    h('span', { class: 'spacer' }),
    canManage() && h('button', { onclick: async (e) => {
      const b = e.currentTarget; b.disabled = true;
      try { const r = await postJson('/compliance/check', {}); toast(`Checked ${r.checked}: ${r.failing} failing`); } catch (err) { toast(err.message); }
      b.disabled = false; load();
    } }, 'Check now'),
    canManage() && h('button', { class: 'primary', onclick: () => ruleForm(null, load, data.templates) }, 'Add rule')), note, body));
  async function load() {
    data = await api('/compliance');
    note.replaceChildren(...[
      data.rules.length > 0 && h('div', { class: 'row', style: { marginBottom: '8px' } },
        h('b', { style: { color: data.failing_results ? 'var(--bad)' : 'var(--accent-2)' } }, data.failing_results ? `${data.failing_results} violation${data.failing_results === 1 ? '' : 's'} on ${data.failing_backups} backup${data.failing_backups === 1 ? '' : 's'}` : '✓ Every checked backup passes'),
        h('span', { class: 'muted' }, `${data.enabled_rules} enabled rule${data.enabled_rules === 1 ? '' : 's'}`))].filter(Boolean));
    const f = filter.value;
    const rules = data.rules.filter((r) => !f || (f === 'failing' ? r.failing > 0 : !r.enabled));
    if (!data.rules.length) {
      body.replaceChildren(empty('No compliance rules yet', 'Rules check every backed-up configuration: "must have an NTP server", "no Telnet on VTY lines", "no default SNMP communities". Start from a template with Add rule.'));
      return;
    }
    body.replaceChildren(h('div', { style: { overflowX: 'auto' } }, h('table', {}, h('thead', {}, h('tr', {}, ['Severity', 'Rule', 'Applies to', 'Pass', 'Fail', ''].map((t) => h('th', {}, t)))),
      h('tbody', {}, rules.map((r) => h('tr', { class: r.enabled ? '' : 'acked' },
        h('td', {}, severityPill(r.severity)),
        h('td', {}, h('div', {}, r.name, !r.enabled && h('span', { class: 'muted' }, ' (disabled)')), r.description && h('div', { class: 'muted' }, r.description), h('div', { style: { fontSize: '12px' } }, ...ruleSummary(r))),
        h('td', { class: 'muted' }, ruleScope(r)),
        h('td', { class: 'num', style: { color: r.passing ? 'var(--accent-2)' : '' } }, num(r.passing)),
        h('td', { class: 'num', style: { color: r.failing ? 'var(--bad)' : '' } }, num(r.failing)),
        h('td', { style: { whiteSpace: 'nowrap' } }, h('button', { onclick: () => ruleResults(r), title: 'Results per backup' }, 'Results'),
          canManage() && [' ', h('button', { onclick: () => ruleForm(r, load, data.templates), title: 'Edit' }, '✎')])))))));
  }
  filter.addEventListener('change', load);
  every(30000, load);
}
async function ruleResults(r) {
  const m = $('#modal');
  const pane = h('div', {}, h('span', { class: 'muted' }, 'Loading…'));
  m.replaceChildren(h('div', { class: 'box', style: { width: 'min(980px, 96vw)', maxHeight: '90vh', overflow: 'auto' } },
    h('div', { class: 'row' }, h('h2', { style: { margin: 0 } }, r.name), severityPill(r.severity), h('span', { class: 'spacer' }), h('button', { onclick: () => { m.hidden = true; } }, 'Close')),
    h('div', { style: { margin: '6px 0 10px', fontSize: '13px' } }, ...ruleSummary(r), h('span', { class: 'muted' }, ` · ${ruleScope(r)}`)), pane));
  m.hidden = false;
  const res = await api('/compliance/results?rule=' + r.id);
  if (!res.results.length) { pane.replaceChildren(h('div', { class: 'muted' }, r.enabled ? 'No backup with a stored configuration falls under this rule yet.' : 'The rule is disabled.')); return; }
  pane.replaceChildren(h('table', {}, h('thead', {}, h('tr', {}, ['', 'Backup', 'Since', 'Details'].map((t) => h('th', {}, t)))),
    h('tbody', {}, res.results.map((x) => h('tr', {},
      h('td', {}, complianceState(x)),
      h('td', {}, h('div', {}, x.device_name || x.backup_name), x.device_name && h('div', { class: 'muted' }, x.backup_name)),
      h('td', { class: 'muted', style: { whiteSpace: 'nowrap' } }, ago(x.since_ms)),
      h('td', { style: { wordBreak: 'break-word' } }, findingsView(x, res.findings_shown)))))));
}
async function ruleForm(r, done, templates = []) {
  const jobs = (await api('/config-backups').catch(() => ({ jobs: [], profiles: [] })));
  const withConfig = jobs.jobs.filter((j) => j.latest_version);
  const blank = { name: '', description: '', severity: 'warning', kind: 'require', patterns: [], block: '', unless: [], ignore_case: false, scope_profile: '', scope_site: '', scope_tag: '', scope_name: '', enabled: true };
  const v = r ? { ...blank, ...r, block: r.block || '' } : { ...blank };
  const m = $('#modal');
  const fields = h('div', { class: 'form' });
  const out = h('div', { class: 'muted', style: { minHeight: '1.4em', marginTop: '8px' } });
  const testOut = h('div', { style: { marginTop: '8px' } });
  const row = (label, el, help) => [h('label', {}, label), el, help ? h('div', { class: 'help' }, help) : null].filter(Boolean);
  const text = (key, attrs = {}) => h('input', { type: 'text', value: v[key] ?? '', ...attrs, oninput: (e) => { v[key] = e.target.value; } });
  const lines = (key, attrs = {}) => h('textarea', { rows: 3, class: 'mono', ...attrs, oninput: (e) => { v[key] = e.target.value.split('\n'); } }, (v[key] || []).join('\n'));
  const select = (key, opts, onchange) => h('select', { onchange: (e) => { v[key] = e.target.value; if (onchange) onchange(); } },
    opts.map(([val, t]) => h('option', { value: val, selected: v[key] === val }, t)));
  function draw() {
    const tpl = !r && templates.length > 0 && h('select', { onchange: (e) => {
      const t = templates.find((x) => x.id === e.target.value);
      if (t) Object.assign(v, { name: t.name, description: t.description, severity: t.severity, kind: t.kind, patterns: [...t.patterns], block: t.block || '', unless: [...t.unless], ignore_case: t.ignore_case });
      draw();
    } }, h('option', { value: '' }, 'Start from a template…'), templates.map((t) => h('option', { value: t.id }, `${t.name} — ${t.vendor}`)));
    fields.replaceChildren(
      ...(tpl ? row('Template', tpl, 'Fills in the rule; change anything before saving') : []),
      ...row('Name', text('name', { placeholder: 'e.g. NTP server configured' })),
      ...row('Description', text('description', { placeholder: 'Why this matters (optional)' })),
      ...row('Severity', select('severity', [['info', 'Info'], ['warning', 'Warning'], ['critical', 'Critical']]), 'Of the alert when a device starts breaking the rule'),
      ...row('Rule', select('kind', [['require', 'Require: a matching line must exist'], ['forbid', 'Forbid: no line may match']])),
      ...row('Lines', lines('patterns', { placeholder: 'ntp server *' }), 'One pattern per line, any of them counts. The whole trimmed line must match; * matches anything, ? one character'),
      ...row('Inside blocks', text('block', { placeholder: 'e.g. interface *Ethernet*  (empty = whole configuration)' }), 'Check each block that starts with a matching line, plus the indented lines under it'),
      ...(v.block ? row('Skip blocks with', lines('unless', { rows: 2, placeholder: 'shutdown' }), 'Blocks containing a matching line are not checked') : []),
      ...row('Ignore case', h('input', { type: 'checkbox', checked: !!v.ignore_case, onchange: (e) => (v.ignore_case = e.target.checked) })),
      ...row('Only profile', text('scope_profile', { placeholder: 'any', list: 'cmp-profiles' }), 'Backup profile name; empty = every backup'),
      h('datalist', { id: 'cmp-profiles' }, jobs.profiles.map((p) => h('option', { value: p.name }))),
      ...row('Only site', text('scope_site', { placeholder: 'any' })),
      ...row('Only tag', text('scope_tag', { placeholder: 'any' })),
      ...row('Only backups named', text('scope_name', { placeholder: 'any, e.g. *core*' })),
      ...row('Enabled', h('input', { type: 'checkbox', checked: !!v.enabled, onchange: (e) => (v.enabled = e.target.checked) })));
  }
  draw();
  const payload = () => ({ name: (v.name || '').trim(), description: v.description || '', severity: v.severity, kind: v.kind, patterns: (v.patterns || []).filter((p) => p.trim()),
    block: (v.block || '').trim() || null, unless: v.block ? (v.unless || []).filter((p) => p.trim()) : [], ignore_case: !!v.ignore_case,
    scope_profile: v.scope_profile || '', scope_site: v.scope_site || '', scope_tag: v.scope_tag || '', scope_name: v.scope_name || '', enabled: !!v.enabled });
  const say = (t, ok) => { out.textContent = t; out.style.color = ok == null ? '' : ok ? 'var(--accent-2)' : 'var(--bad)'; };
  const close = () => { m.hidden = true; if (done) done(); };
  const testPick = h('select', {}, withConfig.map((j) => h('option', { value: j.id }, j.device_name ? `${j.device_name} (${j.name})` : j.name)));
  const tester = withConfig.length > 0 && h('div', { class: 'row', style: { marginTop: '10px' } }, 'Test against', testPick,
    h('button', { onclick: async () => {
      testOut.replaceChildren(h('span', { class: 'muted' }, 'Testing…'));
      try {
        const t = await postJson('/compliance/test', { backup_id: Number(testPick.value), rule: { ...payload(), name: payload().name || 'test' } });
        testOut.replaceChildren(h('div', { style: { color: t.ok ? 'var(--accent-2)' : 'var(--bad)', marginBottom: '4px' } },
          t.ok ? '✓ Passes' : `✗ Fails${t.total ? `: ${t.total} offending line${t.total === 1 ? '' : 's'}` : ': no line matches'}`, v.block ? (t.blocks ? ` (${t.blocks} block${t.blocks === 1 ? '' : 's'} checked)` : ' — but no block starts with a line matching "Inside blocks", so nothing was checked') : ''),
          findingsView({ ok: t.ok, total: t.total, findings: t.findings }, true));
      } catch (e) { testOut.replaceChildren(h('div', { style: { color: 'var(--bad)' } }, e.message)); }
    } }, 'Test'));
  m.replaceChildren(h('div', { class: 'box', style: { width: 'min(720px, 96vw)', maxHeight: '92vh', overflow: 'auto' } }, h('h2', {}, r ? 'Edit compliance rule' : 'Add a compliance rule'), fields,
    tester || h('div', { class: 'muted', style: { marginTop: '8px' } }, 'Rules are tested against stored configurations: add a configuration backup first to try this one.'), testOut, out,
    h('div', { class: 'row', style: { marginTop: '12px' } },
      r && h('button', { class: 'danger', onclick: async () => { if (confirm(`Delete the rule "${r.name}" and its results?`)) { try { await api('/compliance/rules/' + r.id, { method: 'DELETE' }); close(); } catch (e) { say(e.message, false); } } } }, 'Delete'),
      h('span', { class: 'spacer' }),
      h('button', { onclick: () => { m.hidden = true; } }, 'Cancel'),
      h('button', { class: 'primary', onclick: async () => {
        try {
          const res = await api(r ? '/compliance/rules/' + r.id : '/compliance/rules', { method: r ? 'PUT' : 'POST', body: JSON.stringify(payload()) });
          const c = res.check;
          toast(c ? `Saved. Checked ${c.checked} backup${c.checked === 1 ? '' : 's'}: ${c.failing} failing` : 'Saved');
          close();
        } catch (e) { say(e.message, false); }
      } }, 'Save'))));
  m.hidden = false;
}
function deviceCompliance(d) {
  const box = h('div', {}, h('span', { class: 'muted' }, 'Loading…'));
  api('/compliance/results?device=' + d.id).then((res) => {
    if (!res.results.length) { box.replaceChildren(h('div', { class: 'muted' }, 'No compliance results for this device (rules check its configuration backups).')); return; }
    const failing = res.results.filter((x) => !x.ok);
    box.replaceChildren(h('div', { class: 'muted', style: { marginBottom: '4px' } }, failing.length ? `${failing.length} of ${res.results.length} checks fail` : `All ${res.results.length} checks pass`),
      h('table', {}, h('tbody', {}, res.results.map((x) => h('tr', {},
        h('td', {}, complianceState(x)), h('td', {}, h('div', {}, x.rule_name), h('div', { class: 'muted' }, x.severity)),
        h('td', { style: { wordBreak: 'break-word' } }, findingsView(x, res.findings_shown)))))));
  }).catch(() => box.replaceChildren(h('div', { class: 'muted' }, 'Compliance results unavailable.')));
  return box;
}

// ---------- federation ----------
const COLLECTOR_STATE = { ok: ['up', 'Reporting'], late: ['down', 'Late'], silent: ['down', 'Silent'], waiting: ['unknown', 'Waiting for its first report'] };
function collectorTokenDialog(title, r, done) {
  const m = $('#modal');
  m.replaceChildren(h('div', { class: 'box', style: { width: 'min(680px, 96vw)' } }, h('h2', {}, title),
    h('p', {}, 'Copy the token now: it is not shown again. On the remote ONO, add this to its config file (ono.toml) and restart it:'),
    h('pre', { class: 'mono diff', style: { userSelect: 'all' } }, r.config || `token = "${r.token}"`),
    h('p', { class: 'muted' }, 'The remote reports every minute over HTTPS. If this server uses its generated self-signed certificate, copy that certificate file (ono-tls-cert.pem next to this server\'s config) to the remote and set ca_file to it.'),
    h('div', { class: 'row' }, h('span', { class: 'spacer' }), h('button', { class: 'primary', onclick: () => { m.hidden = true; if (done) done(); } }, 'Done'))));
  m.hidden = false;
}
async function collectorDevices(c) {
  const m = $('#modal');
  const q = h('input', { type: 'search', placeholder: 'Filter by name, address, vendor, site…' });
  const list = h('div', {}, h('span', { class: 'muted' }, 'Loading…'));
  m.replaceChildren(h('div', { class: 'box', style: { width: 'min(980px, 96vw)', maxHeight: '90vh', overflow: 'auto' } },
    h('div', { class: 'row' }, h('h2', { style: { margin: 0 } }, c ? `Devices at ${c.name}` : 'Devices at all collectors'), h('span', { class: 'spacer' }), q, h('button', { onclick: () => { m.hidden = true; } }, 'Close')), list));
  m.hidden = false;
  const load = async () => {
    const rows = await api(`/federation/devices?${c ? 'collector=' + c.id + '&' : ''}q=${encodeURIComponent(q.value)}`);
    list.replaceChildren(rows.length ? h('table', { style: { marginTop: '8px' } }, h('thead', {}, h('tr', {}, ['', 'Device', 'Type', 'Address', 'Site', c ? '' : 'Collector', 'Last seen'].map((t) => h('th', {}, t)))),
      h('tbody', {}, rows.map((d) => h('tr', {}, h('td', {}, statusDot(d.status)), h('td', {}, d.name, d.vendor && h('div', { class: 'muted' }, d.vendor)),
        h('td', {}, KIND_LABEL[d.kind] || d.kind), h('td', { class: 'mono' }, d.ip || '–'), h('td', {}, d.site || ''), h('td', {}, c ? '' : d.collector), h('td', { class: 'muted' }, ago(d.last_seen))))))
      : h('div', { class: 'muted', style: { marginTop: '8px' } }, q.value ? 'No device matches.' : 'No devices reported yet.'));
  };
  let t; q.addEventListener('input', () => { clearTimeout(t); t = setTimeout(load, 250); });
  load();
}
async function collectors() {
  const own = h('div'), body = h('div');
  view.append(own, h('div', { class: 'card' }, h('div', { class: 'row', style: { marginBottom: '12px' } },
    h('span', { class: 'muted' }, 'Other ONO installations (branch offices, other networks) can report their devices and events here; their alerts go out from this server.'),
    h('span', { class: 'spacer' }),
    h('button', { onclick: () => collectorDevices(null) }, 'All their devices'),
    canManage() && h('button', { class: 'primary', onclick: async () => {
      const name = prompt('Name for the remote collector (e.g. branch-paris):');
      if (!name) return;
      try { const r = await api('/federation/collectors', { method: 'POST', body: JSON.stringify({ name, central_url: location.origin }) }); collectorTokenDialog(`Collector ${name} added`, r, load); }
      catch (e) { toast(e.message); }
    } }, 'Add collector')), body));
  async function load() {
    const r = await api('/federation/collectors');
    const rep = r.reporting;
    own.replaceChildren(rep ? h('div', { class: 'card', style: { marginBottom: '16px', borderColor: rep.last_error ? 'var(--bad)' : '' } },
      h('b', {}, 'This ONO reports to ', h('span', { class: 'mono' }, rep.central)), ' · ',
      rep.last_error ? h('span', { style: { color: 'var(--bad)' } }, `failing: ${rep.last_error}`) : h('span', { style: { color: 'var(--accent-2)' } }, `last report ${ago(rep.last_ok_ms)} (${num(rep.devices_sent)} devices)`),
      rep.last_error && rep.last_ok_ms && h('span', { class: 'muted' }, ` · last good report ${ago(rep.last_ok_ms)}`)) : '');
    if (!r.collectors.length) {
      body.replaceChildren(empty('No remote collectors yet', 'Install ONO at another site, then Add collector here and put the shown [federation] settings in that installation\'s config file. It keeps working on its own and reports here every minute.'));
      return;
    }
    collectorsCache = r.collectors;
    const traffic = await api('/federation/traffic?minutes=60').catch(() => ({ collectors: [] }));
    const tr = new Map(traffic.collectors.map((x) => [x.collector_id, x]));
    body.replaceChildren(h('div', { style: { overflowX: 'auto' } }, h('table', {}, h('thead', {}, h('tr', {}, ['', 'Collector', 'Last report', 'Devices', 'Traffic, last hour', 'Open alerts there', ''].map((t) => h('th', {}, t)))),
      h('tbody', {}, r.collectors.map((c) => {
        const [dot, label] = COLLECTOR_STATE[c.state] || ['unknown', c.state];
        return h('tr', {},
          h('td', {}, h('span', { class: 'pill' }, statusDot(dot), label)),
          h('td', {}, h('div', {}, c.name, ' ', dashboardLink(c)), h('div', { class: 'muted' }, [c.version && 'v' + c.version, c.last_ip].filter(Boolean).join(' · '))),
          h('td', { class: 'muted' }, c.last_seen_ms ? ago(c.last_seen_ms) : 'never'),
          h('td', {}, num(c.devices), c.down ? h('span', { style: { color: 'var(--bad)' } }, ` (${c.down} down)`) : ''),
          h('td', {}, tr.get(c.id)?.bytes ? h('a', { href: '#/traffic', title: 'Open this collector\'s traffic', onclick: () => store.set('ono.traffic.source', String(c.id)) }, bytes(tr.get(c.id).bytes)) : h('span', { class: 'muted' }, '–')),
          h('td', { class: 'num' }, c.summary && c.summary.open_alerts != null ? num(c.summary.open_alerts) : '–'),
          h('td', { style: { whiteSpace: 'nowrap' } }, h('button', { onclick: () => { location.hash = '#/devices/?where=' + c.id; } }, 'Devices'),
            canManage() && [' ', h('button', { title: 'Issue a new token; the old one stops working', onclick: async () => {
              if (!confirm(`Issue a new token for ${c.name}? It stops reporting until its config has the new one.`)) return;
              try { const t = await api(`/federation/collectors/${c.id}/token`, { method: 'POST', body: '{}' }); collectorTokenDialog(`New token for ${c.name}`, { token: t.token, config: `[federation]\ncentral_url = "${location.origin}"\ntoken = "${t.token}"\n` }, load); } catch (e) { toast(e.message); }
            } }, 'New token'), ' ',
            h('button', { class: 'danger', onclick: async () => {
              if (!confirm(`Remove ${c.name}? Its devices disappear here; events it sent stay.`)) return;
              try { await api('/federation/collectors/' + c.id, { method: 'DELETE' }); load(); } catch (e) { toast(e.message); }
            } }, 'Remove')]));
      })))));
  }
  every(30000, load);
}

// ---------- prefs ----------
const store = {
  get(k) { try { return localStorage.getItem(k); } catch (_) { return null; } },
  set(k, v) { try { localStorage.setItem(k, v); } catch (_) { /* ignore */ } },
};
function applyTheme() {
  const t = store.get('ono.theme');
  if (t === 'light' || t === 'dark') document.documentElement.dataset.theme = t; else delete document.documentElement.dataset.theme;
}
applyTheme();
route();
