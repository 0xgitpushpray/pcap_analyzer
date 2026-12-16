import { parseCapture, CaptureError, LINKTYPES } from './capture.js';
import { dissect, PORT_NAMES } from './dissect.js';
import { compileFilter, FilterError } from './filter.js';
import { buildSampleCapture } from './sample.js';

const $ = (id) => document.getElementById(id);
const el = (tag, cls, text) => {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
};

// ---------------------------------------------------------------------------
// formatting

const nf = new Intl.NumberFormat('en-US');
const fmtInt = (n) => nf.format(n);
function fmtBytes(n) {
  if (n < 1024) return `${n} B`;
  const u = ['KB', 'MB', 'GB', 'TB'];
  let i = -1;
  do { n /= 1024; i++; } while (n >= 1024 && i < u.length - 1);
  return `${n.toFixed(n < 10 ? 2 : n < 100 ? 1 : 0)} ${u[i]}`;
}
function fmtRate(bytesPerSec) {
  const bits = bytesPerSec * 8;
  if (bits < 1000) return `${bits.toFixed(0)} bit/s`;
  if (bits < 1e6) return `${(bits / 1e3).toFixed(1)} kbit/s`;
  if (bits < 1e9) return `${(bits / 1e6).toFixed(2)} Mbit/s`;
  return `${(bits / 1e9).toFixed(2)} Gbit/s`;
}
function fmtDuration(s) {
  if (s < 1) return `${(s * 1000).toFixed(0)} ms`;
  if (s < 60) return `${s.toFixed(s < 10 ? 2 : 1)} s`;
  const m = Math.floor(s / 60), r = s - m * 60;
  if (m < 60) return `${m} min ${r.toFixed(0)} s`;
  const h = Math.floor(m / 60);
  return `${h} h ${m % 60} min`;
}
function fmtClock(ts) {
  if (!ts) return '—';
  const d = new Date(ts * 1000);
  const p = (n, w = 2) => String(n).padStart(w, '0');
  const frac = Math.floor((ts % 1) * 1e6);
  return `${d.getUTCFullYear()}-${p(d.getUTCMonth() + 1)}-${p(d.getUTCDate())} ${p(d.getUTCHours())}:${p(d.getUTCMinutes())}:${p(d.getUTCSeconds())}.${p(frac, 6)} UTC`;
}
const fmtRel = (s) => s.toFixed(6);

// ---------------------------------------------------------------------------
// protocol categories for statistics (fixed order: colour follows the entity)

const CATS = [
  { id: 'tcp', label: 'TCP', keys: ['tcp'] },
  { id: 'tls', label: 'TLS', keys: ['tls'] },
  { id: 'http', label: 'HTTP', keys: ['http'] },
  { id: 'udp', label: 'UDP', keys: ['udp'] },
  { id: 'dns', label: 'DNS', keys: ['dns'] },
  { id: 'icmp', label: 'ICMP', keys: ['icmp', 'icmpv6'] },
  { id: 'arp', label: 'ARP', keys: ['arp'] },
  { id: 'other', label: 'Other', keys: [] },
];
const CAT_OF = {};
for (const c of CATS) for (const k of c.keys) CAT_OF[k] = c.id;
const catOf = (p) => CAT_OF[p.proto] || 'other';
const PROTO_LABEL = { eth: 'Ethernet', sll: 'SLL', null: 'Loopback', ipv4: 'IPv4', ipv6: 'IPv6', arp: 'ARP', icmp: 'ICMP', icmpv6: 'ICMPv6', tcp: 'TCP', udp: 'UDP', dns: 'DNS', http: 'HTTP', tls: 'TLS', dhcp: 'DHCP', ntp: 'NTP', ssdp: 'SSDP', data: 'Data' };

function cssVar(name) { return getComputedStyle(document.documentElement).getPropertyValue(name).trim(); }
let COLORS = null;
function colors() {
  if (COLORS) return COLORS;
  COLORS = {
    tcp: cssVar('--c-tcp'), tls: cssVar('--c-tls'), http: cssVar('--c-http'), udp: cssVar('--c-udp'),
    dns: cssVar('--c-dns'), icmp: cssVar('--c-icmp'), arp: cssVar('--c-arp'), other: cssVar('--c-app'),
    ink: cssVar('--ink'), rail: cssVar('--rail'), ink3: cssVar('--ink-3'), line: cssVar('--line'), panel: cssVar('--panel'), signal: cssVar('--signal'),
  };
  return COLORS;
}

// ---------------------------------------------------------------------------
// state

const state = {
  name: '', size: 0,
  cap: null,
  pk: [],            // packet summaries, index = frame index
  t0: 0,
  stats: null,
  view: 'overview',
  filterFn: null,
  rows: [],          // indexes into pk, filtered and sorted
  sort: { col: 'no', dir: 1 },
  sel: -1,           // selected packet index (into pk)
  detail: null,      // full dissection of the selected packet
  flat: [],          // flattened fields of the detail, for byte lookups
  hl: null,          // hovered byte range
  pick: null,        // selected byte range {s,e,id}
  measure: 'packets',
};

// ---------------------------------------------------------------------------
// loading

const app = $('app');

function setState(s) { app.dataset.state = s; }

function showStatus(html, kind) {
  const box = $('intake-status');
  box.hidden = false;
  box.className = 'intake-status' + (kind === 'error' ? ' is-error' : '');
  box.innerHTML = html;
}

async function openFile(file) {
  if (!file) return;
  showIntake();
  showStatus(`<p>Reading <strong></strong></p><div class="progress"><i></i></div>`);
  $('intake-status').querySelector('strong').textContent = file.name;
  try {
    const buf = await file.arrayBuffer();
    await loadBuffer(buf, file.name, file.size);
  } catch (e) {
    fail(e);
  }
}

function fail(e) {
  console.error(e);
  setState('empty');
  const known = e instanceof CaptureError;
  showStatus('<p><strong>Could not open this file.</strong></p><p></p>', 'error');
  $('intake-status').querySelectorAll('p')[1].textContent = known ? e.message : `Unexpected error while reading: ${e.message || e}. The file may be damaged.`;
}

async function loadBuffer(buf, name, size) {
  setState('loading');
  const cap = parseCapture(buf);
  if (!cap.frames.length) throw new CaptureError('The capture is valid but holds no packets.');
  const n = cap.frames.length;
  const pk = new Array(n);
  const ctx = { isn: new Map() };
  const bar = $('intake-status').querySelector('.progress i');
  const label = $('intake-status').querySelector('p');
  const t0 = cap.frames.reduce((m, f) => Math.min(m, f.ts), Infinity);
  const CHUNK = 4000;
  for (let i = 0; i < n; i += CHUNK) {
    const end = Math.min(n, i + CHUNK);
    for (let j = i; j < end; j++) {
      const f = cap.frames[j];
      const d = dissect(f, ctx, false);
      pk[j] = {
        no: j + 1, ts: f.ts, len: f.origLen, caplen: f.data.length,
        src: d.src, dst: d.dst, sport: d.sport, dport: d.dport,
        proto: d.proto, label: d.label, info: d.info, flags: d.flags, ttl: d.ttl,
        sni: d.sni, dnsName: d.dnsName, httpHost: d.httpHost,
        relSeq: d.relSeq, relAck: d.relAck, warn: d.warn,
        keys: d.layers.map((l) => l.key),
        segs: d.layers.map((l) => [l.key, l.start, l.end]),
      };
    }
    if (n > CHUNK) {
      if (bar) bar.style.setProperty('--p', String(end / n));
      if (label) label.textContent = `Decoding ${fmtInt(end)} of ${fmtInt(n)} packets`;
      await new Promise((r) => setTimeout(r, 0));
    }
  }
  Object.assign(state, { name, size, cap, pk, t0, sel: -1, detail: null, pick: null, hl: null, filterFn: null, sort: { col: 'no', dir: 1 } });
  $('filter-input').value = '';
  setFilterMessage();
  state.stats = computeStats();
  $('intake-status').hidden = true;
  setState('ready');
  renderRail();
  renderOverview();
  applyFilter();
  for (const b of document.querySelectorAll('.nav-item')) b.disabled = false;
  showView('overview');
  document.title = `${name} · pcap analyzer`;
}

// ---------------------------------------------------------------------------
// views

function showIntake() {
  $('intake').hidden = false;
  $('view-overview').hidden = true;
  $('view-packets').hidden = true;
  for (const b of document.querySelectorAll('.nav-item')) b.removeAttribute('aria-current');
}

function showView(v) {
  state.view = v;
  $('intake').hidden = true;
  $('view-overview').hidden = v !== 'overview';
  $('view-packets').hidden = v !== 'packets';
  for (const b of document.querySelectorAll('.nav-item')) {
    if (b.dataset.view === v) b.setAttribute('aria-current', 'page');
    else b.removeAttribute('aria-current');
  }
  if (v === 'overview') requestAnimationFrame(() => { drawTime(); drawField(); });
  if (v === 'packets') {
    requestAnimationFrame(() => {
      renderRows(true);
      if (state.sel < 0 && state.rows.length) selectPacket(state.rows[0], { focus: false });
      else if (state.sel >= 0) scrollToSel();
    });
  }
}

// ---------------------------------------------------------------------------
// rail

function renderRail() {
  const s = state.stats;
  const facts = $('facts');
  facts.hidden = false;
  facts.innerHTML = '';
  const link = state.cap.linktypes.map((l) => LINKTYPES[l] || `type ${l}`).join(', ');
  const rows = [
    ['File', state.name],
    ['Size', fmtBytes(state.size)],
    ['Format', state.cap.format],
    ['Link', link],
    ['Packets', fmtInt(state.pk.length)],
    ['Started', fmtClock(s.first)],
    ['Duration', fmtDuration(s.duration)],
  ];
  for (const [k, v] of rows) {
    const d = el('div');
    d.append(el('dt', '', k), el('dd', '', v));
    facts.append(d);
  }
  if (state.cap.truncatedFile) {
    const d = el('div');
    d.append(el('dt', '', 'Note'), el('dd', 'warn', 'The file ends mid-packet. Packets up to the cut are shown.'));
    facts.append(d);
  }
  $('nav-count').textContent = fmtInt(state.pk.length);
}

// ---------------------------------------------------------------------------
// statistics

function computeStats() {
  const pk = state.pk;
  const cats = {};
  for (const c of CATS) cats[c.id] = { packets: 0, bytes: 0, members: new Set() };
  const hosts = new Map();
  const ports = new Map();
  let bytes = 0, first = Infinity, last = -Infinity;
  for (const p of pk) {
    bytes += p.len;
    if (p.ts < first) first = p.ts;
    if (p.ts > last) last = p.ts;
    const c = cats[catOf(p)];
    c.packets++; c.bytes += p.len;
    if (catOf(p) === 'other') c.members.add(PROTO_LABEL[p.proto] || p.proto);
    for (const a of [p.src, p.dst]) {
      if (!a) continue;
      const h = hosts.get(a) || { packets: 0, bytes: 0 };
      h.packets++; h.bytes += p.len;
      hosts.set(a, h);
    }
    if (p.sport !== null && p.sport !== undefined) {
      // count the service side: the lower or well-known port
      const port = PORT_NAMES[p.dport] ? p.dport : PORT_NAMES[p.sport] ? p.sport : Math.min(p.sport, p.dport);
      const l4 = p.keys.includes('tcp') ? 'tcp' : 'udp';
      const key = `${l4}/${port}`;
      const e = ports.get(key) || { port, l4, packets: 0, bytes: 0 };
      e.packets++; e.bytes += p.len;
      ports.set(key, e);
    }
  }
  const duration = Math.max(0, last - first);
  return {
    cats, bytes, first, last, duration,
    hosts: [...hosts].map(([addr, v]) => ({ addr, ...v })).sort((a, b) => b.bytes - a.bytes).slice(0, 10),
    ports: [...ports.values()].sort((a, b) => b.packets - a.packets).slice(0, 10),
  };
}

// ---------------------------------------------------------------------------
// overview

function renderOverview() {
  const s = state.stats;
  $('ov-file').textContent = state.name;
  const plate = $('ov-plate');
  plate.innerHTML = '';
  const avg = s.duration > 0 ? fmtRate(s.bytes / s.duration) : '—';
  for (const [k, v] of [
    ['Packets', fmtInt(state.pk.length)],
    ['Data', fmtBytes(s.bytes)],
    ['Duration', fmtDuration(s.duration)],
    ['Average rate', avg],
    ['Mean size', `${Math.round(s.bytes / state.pk.length)} B`],
  ]) {
    const d = el('div');
    d.append(el('dt', '', k), el('dd', '', v));
    plate.append(d);
  }
  renderMix();
  renderRank();
  buildTimeBins();
  renderTimeTable();
  renderFieldLegend();
}

function catLabel(c) {
  const st = state.stats.cats[c.id];
  if (c.id === 'other' && st.members.size) return `Other (${[...st.members].slice(0, 4).join(', ')}${st.members.size > 4 ? '…' : ''})`;
  return c.label;
}

function renderMix() {
  const s = state.stats;
  const m = state.measure;
  const total = m === 'packets' ? state.pk.length : s.bytes;
  const cable = $('mix-cable');
  cable.innerHTML = '';
  const tbody = $('mix-table').tBodies[0];
  tbody.innerHTML = '';
  for (const c of CATS) {
    const st = s.cats[c.id];
    if (!st.packets) continue;
    const v = m === 'packets' ? st.packets : st.bytes;
    const share = v / total;
    if (v > 0) {
      const b = el('button', `k-${c.id}`);
      b.type = 'button';
      b.style.setProperty('--g', String(v));
      b.setAttribute('aria-label', `${c.label}: ${(share * 100).toFixed(1)}% of ${m}. List these packets.`);
      b.title = `${c.label} · ${(share * 100).toFixed(1)}%`;
      if (share >= 0.07) b.append(el('span', 'tape', c.label));
      b.addEventListener('click', () => filterTo(catFilter(c)));
      cable.append(b);
    }
    const tr = el('tr');
    tr.tabIndex = 0;
    const td0 = el('td');
    const tag = el('span', `proto-tag k-${c.id}`);
    tag.append(el('span', 'tape', c.label));
    td0.append(tag);
    if (c.id === 'other' && st.members.size) td0.append(el('span', 'sub', `  ${[...st.members].join(', ')}`));
    tr.append(
      td0,
      el('td', 'num', fmtInt(st.packets)),
      el('td', 'num', `${((st.packets / state.pk.length) * 100).toFixed(1)}%`),
      el('td', 'num', fmtBytes(st.bytes)),
      el('td', 'num', `${((st.bytes / s.bytes) * 100).toFixed(1)}%`),
    );
    const go = () => filterTo(catFilter(c));
    tr.addEventListener('click', go);
    tr.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); go(); } });
    tbody.append(tr);
  }
}

function catFilter(c) {
  if (c.id === 'tcp') return 'tcp !tls !http';
  if (c.id === 'udp') return 'udp !dns !dhcp !ntp !ssdp';
  if (c.id === 'other') return '!tcp !udp !icmp !arp or dhcp or ntp or ssdp';
  return c.id;
}

function renderRank() {
  const s = state.stats;
  const fill = (tbody, rows, label, filter) => {
    tbody.innerHTML = '';
    const max = Math.max(1, ...rows.map((r) => r.bytes));
    for (const r of rows) {
      const tr = el('tr');
      tr.tabIndex = 0;
      const td = el('td');
      td.append(label(r));
      const bar = el('div', 'bar');
      const i = el('i');
      i.style.width = `${(r.bytes / max) * 100}%`;
      bar.append(i);
      const tdb = el('td');
      tdb.append(bar);
      tr.append(td, el('td', 'num', fmtInt(r.packets)), el('td', 'num', fmtBytes(r.bytes)), tdb);
      const go = () => filterTo(filter(r));
      tr.addEventListener('click', go);
      tr.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); go(); } });
      tbody.append(tr);
    }
  };
  fill($('talk-table').tBodies[0], s.hosts, (r) => el('span', 'mono', r.addr), (r) => `ip.addr==${r.addr}`);
  fill($('port-table').tBodies[0], s.ports, (r) => {
    const f = document.createDocumentFragment();
    f.append(el('span', 'mono', `${r.l4}/${r.port}`));
    if (PORT_NAMES[r.port]) f.append(el('span', 'sub', `  ${PORT_NAMES[r.port]}`));
    return f;
  }, (r) => `${r.l4}.port==${r.port}`);
}

// traffic over time ----------------------------------------------------------
let timeBins = null;
function buildTimeBins() {
  const s = state.stats;
  const dur = s.duration || 1;
  const nb = Math.max(1, Math.min(120, Math.ceil(dur) || 1, state.pk.length));
  const step = dur / nb;
  const bins = Array.from({ length: nb }, (_, i) => ({ t: i * step, counts: {}, total: 0, bytes: 0, firstNo: Infinity, lastNo: 0 }));
  for (const p of state.pk) {
    const i = Math.min(nb - 1, Math.floor(((p.ts - s.first) / dur) * nb));
    const b = bins[i];
    const c = catOf(p);
    b.counts[c] = (b.counts[c] || 0) + 1;
    b.total++;
    b.bytes += p.len;
    if (p.no < b.firstNo) b.firstNo = p.no;
    if (p.no > b.lastNo) b.lastNo = p.no;
  }
  timeBins = { bins, step, max: Math.max(...bins.map((b) => b.total)) };
  $('time-note').textContent = `${nb} intervals of ${fmtDuration(step)}. Select an interval to list its packets.`;
}

function setupCanvas(canvas, cssH) {
  const dpr = window.devicePixelRatio || 1;
  const w = canvas.clientWidth;
  if (!w) return null;
  canvas.style.height = `${cssH}px`;
  canvas.width = Math.round(w * dpr);
  canvas.height = Math.round(cssH * dpr);
  const g = canvas.getContext('2d');
  g.setTransform(dpr, 0, 0, dpr, 0, 0);
  return { g, w, h: cssH };
}

let timeHover = -1;
function drawTime() {
  if (!timeBins || $('view-overview').hidden || $('time-chart').hidden) return;
  const cv = $('time-canvas');
  const s = setupCanvas(cv, 200);
  if (!s) return;
  const { g, w, h } = s;
  const C = colors();
  const padL = 44, padR = 8, padT = 10, padB = 24;
  const pw = w - padL - padR, ph = h - padT - padB;
  const { bins, max } = timeBins;
  const nice = niceMax(max);
  g.clearRect(0, 0, w, h);
  g.font = '11px "JetBrains Mono", ui-monospace, monospace';
  g.fillStyle = C.ink3;
  g.textBaseline = 'middle';
  g.textAlign = 'right';
  for (let k = 0; k <= 4; k++) {
    const y = padT + ph - (k / 4) * ph;
    g.strokeStyle = k === 0 ? '#b9beb8' : '#e1e4df';
    g.lineWidth = 1;
    g.beginPath(); g.moveTo(padL, Math.round(y) + 0.5); g.lineTo(w - padR, Math.round(y) + 0.5); g.stroke();
    g.fillText(fmtInt(Math.round((nice * k) / 4)), padL - 8, y);
  }
  const bw = pw / bins.length;
  const gap = bw > 4 ? 1 : 0;
  bins.forEach((b, i) => {
    let y = padT + ph;
    const x = padL + i * bw;
    if (i === timeHover) {
      g.fillStyle = 'rgba(23,25,27,0.06)';
      g.fillRect(x, padT, bw, ph);
    }
    let firstSeg = true;
    for (const c of CATS) {
      const v = b.counts[c.id];
      if (!v) continue;
      const hgt = (v / nice) * ph;
      g.fillStyle = C[c.id];
      const top = y - hgt;
      g.fillRect(x + gap / 2, top + (firstSeg ? 0 : 1), Math.max(1, bw - gap), Math.max(0.5, hgt - (firstSeg ? 0 : 1)));
      y = top;
      firstSeg = false;
    }
  });
  // x axis labels
  g.textAlign = 'center';
  g.textBaseline = 'top';
  g.fillStyle = C.ink3;
  const dur = state.stats.duration;
  const ticks = Math.max(1, Math.min(6, bins.length, Math.floor(pw / 72)));
  for (let k = 0; k <= ticks; k++) {
    const x = padL + (k / ticks) * pw;
    g.textAlign = k === 0 ? 'left' : k === ticks ? 'right' : 'center';
    g.fillText(`${fmtTick((k / ticks) * dur)}`, x, h - padB + 8);
  }
}
function fmtTick(s) {
  if (s === 0) return '0 s';
  if (s < 10) return `${s.toFixed(1)} s`;
  if (s < 120) return `${Math.round(s)} s`;
  return `${(s / 60).toFixed(1)} min`;
}
function niceMax(v) {
  if (v <= 4) return 4;
  const p = Math.pow(10, Math.floor(Math.log10(v)));
  for (const m of [1, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10]) if (m * p >= v) return m * p;
  return v;
}
function timeBinAt(e) {
  const cv = $('time-canvas');
  const r = cv.getBoundingClientRect();
  const x = e.clientX - r.left;
  const padL = 44, padR = 8;
  const pw = r.width - padL - padR;
  const i = Math.floor(((x - padL) / pw) * timeBins.bins.length);
  return i >= 0 && i < timeBins.bins.length ? i : -1;
}
function showTimeTip(e, i) {
  const tip = $('time-tip');
  if (i < 0 || !timeBins.bins[i].total) { tip.hidden = true; return; }
  const b = timeBins.bins[i];
  tip.innerHTML = '';
  tip.append(el('b', '', `${fmtInt(b.total)} packets`));
  tip.append(el('div', 'mono', `${b.t.toFixed(2)} – ${(b.t + timeBins.step).toFixed(2)} s · ${fmtBytes(b.bytes)}`));
  for (const c of CATS) {
    if (!b.counts[c.id]) continue;
    const r = el('div', `tt-row k-${c.id}`);
    r.append(el('i'), el('span', '', c.label), el('span', '', fmtInt(b.counts[c.id])));
    tip.append(r);
  }
  placeTip(tip, e, $('time-chart'));
}
function placeTip(tip, e, host) {
  tip.hidden = false;
  const r = host.getBoundingClientRect();
  let x = e.clientX - r.left + 14;
  let y = e.clientY - r.top + 14;
  const tw = tip.offsetWidth, th = tip.offsetHeight;
  if (x + tw > r.width) x = e.clientX - r.left - tw - 14;
  if (y + th > r.height + 40) y = e.clientY - r.top - th - 10;
  tip.style.left = `${Math.max(0, x)}px`;
  tip.style.top = `${y}px`;
}
function renderTimeTable() {
  const wrap = $('time-table');
  wrap.innerHTML = '';
  const t = el('table', 'table');
  const head = el('tr');
  for (const h of ['From (s)', 'Packets', 'Bytes', ...CATS.map((c) => c.label)]) {
    const th = el('th', h === 'From (s)' ? '' : 'num', h);
    th.scope = 'col';
    head.append(th);
  }
  const thead = el('thead'); thead.append(head);
  const tb = el('tbody');
  timeBins.bins.forEach((b, i) => {
    if (!b.total) return;
    const tr = el('tr');
    tr.tabIndex = 0;
    tr.append(el('td', 'mono', b.t.toFixed(2)), el('td', 'num', fmtInt(b.total)), el('td', 'num', fmtBytes(b.bytes)), ...CATS.map((c) => el('td', 'num', b.counts[c.id] ? fmtInt(b.counts[c.id]) : '')));
    const go = () => openTimeBin(i);
    tr.addEventListener('click', go);
    tr.addEventListener('keydown', (e) => { if (e.key === 'Enter') go(); });
    tb.append(tr);
  });
  t.append(thead, tb);
  wrap.append(t);
}
function openTimeBin(i) {
  const b = timeBins.bins[i];
  if (!b || !b.total) return;
  filterTo(`no>=${b.firstNo} no<=${b.lastNo}`);
}

// packet field ----------------------------------------------------------------
let fieldGeo = null;
function drawField() {
  if ($('view-overview').hidden) return;
  const cv = $('field-canvas');
  const INSET = 3; // room for the selection ring on the outer cells
  const w = cv.clientWidth - INSET * 2;
  if (w <= 0) return;
  const n = state.pk.length;
  // choose a cell size so the whole capture fits in at most ~260px of height
  const maxH = 260;
  let cell = 12, per = 1;
  const fit = (c) => Math.floor((w + 2) / (c + 2)) * Math.floor((maxH + 2) / (c + 2));
  while (cell > 3 && fit(cell) < n) cell--;
  if (fit(cell) < n) per = Math.ceil(n / fit(cell));
  const gap = cell >= 6 ? 2 : 1;
  const cols = Math.floor((w + gap) / (cell + gap));
  const cells = Math.ceil(n / per);
  const rows = Math.ceil(cells / cols);
  const h = rows * (cell + gap) - gap;
  const s = setupCanvas(cv, Math.max(h, cell) + INSET * 2);
  const C = colors();
  const g = s.g;
  g.clearRect(0, 0, s.w, s.h);
  g.translate(INSET, INSET);
  for (let k = 0; k < cells; k++) {
    // with several packets per cell, colour by the most common category
    let cat;
    if (per === 1) cat = catOf(state.pk[k]);
    else {
      const cnt = {};
      let best = 'other', bn = 0;
      for (let j = k * per; j < Math.min(n, (k + 1) * per); j++) {
        const c = catOf(state.pk[j]);
        cnt[c] = (cnt[c] || 0) + 1;
        if (cnt[c] > bn) { bn = cnt[c]; best = c; }
      }
      cat = best;
    }
    const x = (k % cols) * (cell + gap), y = Math.floor(k / cols) * (cell + gap);
    g.fillStyle = C[cat];
    g.fillRect(x, y, cell, cell);
  }
  // the selected packet: a signal-yellow ring with a graphite edge, legible even at 3px cells
  if (state.sel >= 0) {
    const k = Math.floor(state.sel / per);
    const x = (k % cols) * (cell + gap), y = Math.floor(k / cols) * (cell + gap);
    g.fillStyle = C.rail;
    g.fillRect(x - 3, y - 3, cell + 6, cell + 6);
    g.fillStyle = C.signal;
    g.fillRect(x - 2, y - 2, cell + 4, cell + 4);
    g.fillStyle = C[catOf(state.pk[state.sel])];
    g.fillRect(x, y, cell, cell);
  }
  fieldGeo = { cell, gap, cols, per, cells };
  $('field-meta').textContent = per === 1 ? `${fmtInt(n)} cells, one per packet, in capture order` : `${fmtInt(cells)} cells, ${per} packets each, in capture order`;
}
function fieldIndexAt(e) {
  if (!fieldGeo) return -1;
  const r = $('field-canvas').getBoundingClientRect();
  const x = e.clientX - r.left - 3, y = e.clientY - r.top - 3;
  const { cell, gap, cols, per, cells } = fieldGeo;
  const c = Math.floor(x / (cell + gap)), row = Math.floor(y / (cell + gap));
  if (c < 0 || c >= cols) return -1;
  const k = row * cols + c;
  return k >= 0 && k < cells ? k * per : -1;
}
function renderFieldLegend() {
  const ul = $('field-legend');
  ul.innerHTML = '';
  for (const c of CATS) {
    if (!state.stats.cats[c.id].packets) continue;
    const li = el('li');
    li.append(el('i', `k-${c.id}`), document.createTextNode(catLabel(c)));
    ul.append(li);
  }
}

// ---------------------------------------------------------------------------
// filtering & sorting

function filterTo(text) {
  $('filter-input').value = text;
  applyFilter();
  showView('packets');
}

function setFilterMessage(text, isError) {
  const m = $('filter-msg');
  m.className = 'filter-msg' + (isError ? ' is-error' : '');
  m.textContent = text || '';
  $('filter-form').classList.toggle('is-error', !!isError);
}

function applyFilter() {
  const text = $('filter-input').value;
  $('filter-clear').hidden = !text;
  let fn = null;
  try {
    fn = compileFilter(text);
  } catch (e) {
    if (e instanceof FilterError) { setFilterMessage(e.message, true); return; }
    throw e;
  }
  state.filterFn = fn;
  const rows = [];
  for (let i = 0; i < state.pk.length; i++) if (!fn || fn(state.pk[i])) rows.push(i);
  state.rows = rows;
  sortRows();
  const total = state.pk.length;
  if (fn) {
    const m = $('filter-msg');
    m.className = 'filter-msg';
    m.innerHTML = '';
    m.append(el('b', '', fmtInt(rows.length)), document.createTextNode(` of ${fmtInt(total)} packets`));
    $('filter-form').classList.remove('is-error');
  } else setFilterMessage(`${fmtInt(total)} packets`);
  $('plist-empty').hidden = rows.length > 0;
  if (!rows.length) $('plist-empty-msg').textContent = `Nothing in this capture matches “${text.trim()}”.`;
  renderRows(true);
  // keep the selection if it survived the filter, else select the first match
  if (rows.length && (state.sel < 0 || !rows.includes(state.sel))) selectPacket(rows[0], { focus: false });
  else if (state.sel >= 0) scrollToSel();
}

function sortRows() {
  const { col, dir } = state.sort;
  const pk = state.pk;
  const key = {
    no: (i) => i,
    ts: (i) => pk[i].ts,
    len: (i) => pk[i].len,
    src: (i) => pk[i].src,
    dst: (i) => pk[i].dst,
    proto: (i) => pk[i].label,
  }[col];
  state.rows.sort((a, b) => {
    const x = key(a), y = key(b);
    return (x < y ? -1 : x > y ? 1 : a - b) * dir;
  });
  for (const th of document.querySelectorAll('.th[data-sort]')) {
    if (th.dataset.sort === col) th.setAttribute('aria-sort', dir > 0 ? 'ascending' : 'descending');
    else th.removeAttribute('aria-sort');
  }
}

// ---------------------------------------------------------------------------
// packet list (virtualised)

let ROW_H = 28;
function readRowH() {
  ROW_H = parseFloat(getComputedStyle(document.documentElement).getPropertyValue('--row-h')) || 28;
}
readRowH();
const body = $('plist-body');
const spacer = $('plist-spacer');
const rowPool = new Map();

function renderRows(reset) {
  if ($('view-packets').hidden) return;
  const n = state.rows.length;
  spacer.style.height = `${n * ROW_H}px`;
  body.setAttribute('aria-rowcount', String(n));
  if (reset) { for (const r of rowPool.values()) r.remove(); rowPool.clear(); }
  const top = body.scrollTop, h = body.clientHeight || 400;
  const a = Math.max(0, Math.floor(top / ROW_H) - 8);
  const b = Math.min(n, Math.ceil((top + h) / ROW_H) + 8);
  const keep = new Set();
  for (let r = a; r < b; r++) {
    const idx = state.rows[r];
    keep.add(idx);
    let row = rowPool.get(idx);
    if (!row) {
      row = makeRow(state.pk[idx]);
      rowPool.set(idx, row);
      spacer.append(row);
    }
    row.style.transform = `translateY(${r * ROW_H}px)`;
    row.setAttribute('aria-rowindex', String(r + 1));
    row.classList.toggle('is-sel', idx === state.sel);
    row.setAttribute('aria-selected', idx === state.sel ? 'true' : 'false');
  }
  for (const [idx, row] of rowPool) if (!keep.has(idx)) { row.remove(); rowPool.delete(idx); }
  if (state.sel >= 0) body.setAttribute('aria-activedescendant', `pr-${state.sel}`);
}

function makeRow(p) {
  const row = el('div', 'prow');
  row.id = `pr-${p.no - 1}`;
  row.setAttribute('role', 'row');
  row.dataset.i = String(p.no - 1);
  const cell = (cls, text) => { const s = el('span', cls, text); s.setAttribute('role', 'gridcell'); return s; };
  const proto = cell('c-proto');
  const tag = el('span', `proto-tag k-${p.proto}`);
  tag.append(el('span', 'tape', p.label));
  proto.append(tag);
  const info = cell('c-info');
  if (p.warn) { info.append(el('span', 'warn-mark', '!')); info.title = p.warn; }
  info.append(document.createTextNode(p.info));
  const mini = cell('c-mini');
  mini.setAttribute('aria-hidden', 'true');
  const strip = el('span', 'mini');
  for (const [k, s, e] of p.segs) {
    const i = el('i', `k-${k}`);
    i.style.setProperty('--g', String(Math.max(1, e - s)));
    strip.append(i);
  }
  mini.append(strip);
  row.append(
    cell('c-no', String(p.no)),
    cell('c-time', fmtRel(p.ts - state.t0)),
    cell('c-addr c-src', p.src),
    cell('c-addr c-dst', p.dst),
    proto,
    cell('c-len', String(p.len)),
    info,
    mini,
    cell('c-route', `${p.src} → ${p.dst}`),
  );
  return row;
}

let scrollRaf = 0;
body.addEventListener('scroll', () => {
  if (scrollRaf) return;
  scrollRaf = requestAnimationFrame(() => { scrollRaf = 0; renderRows(false); });
});
body.addEventListener('click', (e) => {
  const row = e.target.closest('.prow');
  if (row) selectPacket(Number(row.dataset.i), { focus: true });
});
body.addEventListener('keydown', (e) => {
  const n = state.rows.length;
  if (!n) return;
  let r = state.rows.indexOf(state.sel);
  const page = Math.max(1, Math.floor(body.clientHeight / ROW_H) - 1);
  switch (e.key) {
    case 'ArrowDown': case 'j': r = Math.min(n - 1, r + 1); break;
    case 'ArrowUp': case 'k': r = Math.max(0, r - 1); break;
    case 'PageDown': r = Math.min(n - 1, r + page); break;
    case 'PageUp': r = Math.max(0, r - page); break;
    case 'Home': r = 0; break;
    case 'End': r = n - 1; break;
    default: return;
  }
  e.preventDefault();
  selectPacket(state.rows[r], { focus: true });
});

function scrollToSel() {
  const r = state.rows.indexOf(state.sel);
  if (r < 0) return;
  const y = r * ROW_H;
  if (y < body.scrollTop) body.scrollTop = y;
  else if (y + ROW_H > body.scrollTop + body.clientHeight) body.scrollTop = y + ROW_H - body.clientHeight;
  renderRows(false);
}

for (const th of document.querySelectorAll('.th[data-sort]')) {
  th.addEventListener('click', () => {
    const col = th.dataset.sort;
    state.sort = { col, dir: state.sort.col === col ? -state.sort.dir : 1 };
    sortRows();
    renderRows(true);
    scrollToSel();
  });
}

// ---------------------------------------------------------------------------
// packet detail

function selectPacket(i, { focus } = {}) {
  if (i < 0 || i >= state.pk.length) return;
  const changed = state.sel !== i;
  state.sel = i;
  scrollToSel();
  if (focus && document.activeElement !== body) body.focus({ preventScroll: true });
  if (!changed && state.detail) return;
  const p = state.pk[i];
  const frame = state.cap.frames[i];
  const d = dissect(frame, { fixed: { relSeq: p.relSeq, relAck: p.relAck } }, true);
  state.detail = d;
  state.pick = null;
  state.hl = null;
  state.flat = flatten(d);
  renderRunBand(p, d);
  renderTree(d);
  renderHex(frame.data, d);
  setHexStatus();
}

function flatten(d) {
  const out = [];
  d.layers.forEach((l, li) => {
    out.push({ id: `L${li}`, depth: 0, start: l.start, end: l.end, path: l.name, layer: li });
    const walk = (nodes, depth, prefix) => nodes.forEach((n, k) => {
      const id = `${prefix}.${k}`;
      out.push({ id, depth, start: n.start, end: n.end, path: `${l.name} › ${n.label}`, layer: li });
      if (n.children) walk(n.children, depth + 1, id);
    });
    if (l.fields) walk(l.fields, 1, `L${li}`);
  });
  return out;
}

function renderRunBand(p, d) {
  $('run-title').textContent = `Packet ${fmtInt(p.no)} · ${p.label}`;
  const meta = $('run-meta');
  meta.innerHTML = '';
  const bits = [`${fmtInt(p.len)} bytes on wire`, p.caplen !== p.len ? `${fmtInt(p.caplen)} captured` : null, `+${fmtRel(p.ts - state.t0)} s`, fmtClock(p.ts)].filter(Boolean);
  meta.append(document.createTextNode(bits.join(' · ')));
  if (d.warn) { meta.append(document.createTextNode(' · ')); meta.append(el('span', 'warn', d.warn)); }
  const run = $('run');
  run.replaceChildren(...cableSegments(d.layers, true));
  run.classList.remove('is-fresh');
  void run.offsetWidth;
  run.classList.add('is-fresh');
}

function cableSegments(layers, interactive) {
  return layers.map((l, li) => {
    const seg = el(interactive ? 'button' : 'div', `seg k-${l.key}`);
    if (interactive) {
      seg.type = 'button';
      seg.dataset.layer = String(li);
      seg.setAttribute('aria-label', `${l.name}, bytes ${l.start} to ${l.end - 1}, ${l.end - l.start} bytes. Select layer.`);
    }
    seg.style.setProperty('--g', String(Math.max(1, l.end - l.start)));
    seg.style.setProperty('--i', String(li));
    const cable = el('span', 'seg-cable');
    // DNS keeps its layer name so mDNS and LLMNR read as themselves
    const tapeText = l.key === 'dns' ? l.name : PROTO_LABEL[l.key] || l.name;
    const tape = el('span', 'tape');
    if (l.key === 'eth') tape.append(el('span', 't-long', 'Ethernet'), el('span', 't-short', 'Eth'));
    else tape.textContent = tapeText;
    cable.append(tape);
    const n = l.end - l.start;
    const bytesEl = el('span', 'seg-bytes');
    bytesEl.append(el('b', '', `${fmtInt(n)} B`), el('span', '', `${l.start}–${l.end - 1}`));
    seg.append(cable, bytesEl);
    return seg;
  });
}

const run = $('run');
run.addEventListener('click', (e) => {
  const seg = e.target.closest('.seg');
  if (!seg) return;
  const li = Number(seg.dataset.layer);
  pickId(`L${li}`, true);
});
run.addEventListener('mouseover', (e) => {
  const seg = e.target.closest('.seg');
  if (seg) hoverId(`L${seg.dataset.layer}`);
});
run.addEventListener('mouseleave', () => hoverId(null));

// tree --------------------------------------------------------------------------
const CHEV = '<svg class="chev" viewBox="0 0 16 16" aria-hidden="true"><path d="M6 3.5L10.5 8 6 12.5"/></svg>';

function renderTree(d) {
  const tree = $('tree');
  tree.innerHTML = '';
  d.layers.forEach((l, li) => {
    const wrap = el('div', 'layer');
    wrap.setAttribute('role', 'none');
    const head = el('button', 'layer-head');
    head.type = 'button';
    head.dataset.id = `L${li}`;
    head.setAttribute('role', 'treeitem');
    head.tabIndex = li === 0 ? 0 : -1;
    const open = l.key !== 'eth' && l.key !== 'sll' && l.key !== 'null' || d.layers.length <= 2;
    head.setAttribute('aria-expanded', String(open));
    head.innerHTML = CHEV;
    const tag = el('span', `proto-tag k-${l.key}`);
    tag.append(el('span', 'tape', l.name));
    head.append(tag, el('span', 'layer-sum', l.summary || `${l.end - l.start} bytes`));
    const bodyEl = el('div', 'layer-body');
    bodyEl.setAttribute('role', 'group');
    bodyEl.hidden = !open;
    if (l.fields) appendFields(bodyEl, l.fields, 1, `L${li}`);
    wrap.append(head, bodyEl);
    tree.append(wrap);
  });
}

function appendFields(parent, nodes, depth, prefix) {
  nodes.forEach((n, k) => {
    const id = `${prefix}.${k}`;
    const f = el('button', 'f' + (n.value === '' ? ' no-val' : ''));
    f.type = 'button';
    f.dataset.id = id;
    f.setAttribute('role', 'treeitem');
    f.tabIndex = -1;
    f.style.setProperty('--d', String(depth - 1));
    if (n.children) {
      f.setAttribute('aria-expanded', 'false');
      f.innerHTML = CHEV;
    } else f.append(el('span', 'chev-space'));
    f.append(el('span', 'f-label', n.label));
    if (n.value !== '') f.append(el('span', 'f-val', n.value));
    parent.append(f);
    if (n.children) {
      const kids = el('div', 'f-kids');
      kids.setAttribute('role', 'group');
      kids.hidden = true;
      appendFields(kids, n.children, depth + 1, id);
      parent.append(kids);
    }
  });
}

const tree = $('tree');
tree.addEventListener('click', (e) => {
  const item = e.target.closest('.layer-head, .f');
  if (!item) return;
  if (item.hasAttribute('aria-expanded')) {
    const open = item.getAttribute('aria-expanded') !== 'true';
    const onChev = e.target.closest('.chev') || item.classList.contains('layer-head');
    const isSel = state.pick && state.pick.id === item.dataset.id;
    // a click on an already-selected node toggles it; a first click selects and opens
    if (onChev || isSel || open) {
      item.setAttribute('aria-expanded', String(open));
      const kids = item.nextElementSibling;
      if (kids) kids.hidden = !open;
    }
  }
  pickId(item.dataset.id, false);
});
tree.addEventListener('mouseover', (e) => {
  const item = e.target.closest('.layer-head, .f');
  if (item) hoverId(item.dataset.id);
});
tree.addEventListener('mouseleave', () => hoverId(null));
tree.addEventListener('keydown', (e) => {
  const items = [...tree.querySelectorAll('.layer-head, .f')].filter((x) => x.offsetParent !== null);
  const cur = document.activeElement;
  const i = items.indexOf(cur);
  if (i < 0) return;
  let next = null;
  if (e.key === 'ArrowDown') next = items[i + 1];
  else if (e.key === 'ArrowUp') next = items[i - 1];
  else if (e.key === 'ArrowRight' && cur.getAttribute('aria-expanded') === 'false') { cur.click(); e.preventDefault(); return; }
  else if (e.key === 'ArrowLeft' && cur.getAttribute('aria-expanded') === 'true') {
    cur.setAttribute('aria-expanded', 'false');
    cur.nextElementSibling.hidden = true;
    e.preventDefault();
    return;
  } else return;
  e.preventDefault();
  if (next) { next.focus(); pickId(next.dataset.id, false); }
});

function rangeOf(id) {
  return state.flat.find((f) => f.id === id) || null;
}

function setRoving(id) {
  const node = tree.querySelector(`[data-id="${id}"]`);
  if (!node) return;
  for (const n of tree.querySelectorAll('[tabindex="0"]')) n.tabIndex = -1;
  node.tabIndex = 0;
}

function pickId(id, revealInTree) {
  const f = rangeOf(id);
  setRoving(id);
  state.pick = f ? { s: f.start, e: f.end, id, layer: f.layer } : null;
  paintPick();
  if (revealInTree && f) {
    const node = tree.querySelector(`[data-id="${id}"]`);
    if (node) {
      if (node.getAttribute('aria-expanded') === 'false') { node.setAttribute('aria-expanded', 'true'); node.nextElementSibling.hidden = false; }
      node.scrollIntoView({ block: 'nearest' });
    }
  }
  setHexStatus();
}

function hoverId(id) {
  const f = id ? rangeOf(id) : null;
  state.hl = f ? { s: f.start, e: f.end, id, layer: f.layer } : null;
  paintHover();
  setHexStatus();
}

function paintPick() {
  const p = state.pick;
  for (const n of tree.querySelectorAll('.is-sel')) n.classList.remove('is-sel');
  for (const n of run.querySelectorAll('.seg.is-sel')) n.classList.remove('is-sel');
  if (p) {
    const node = tree.querySelector(`[data-id="${p.id}"]`);
    if (node) node.classList.add('is-sel');
    const seg = run.querySelector(`.seg[data-layer="${p.layer}"]`);
    if (seg) seg.classList.add('is-sel');
  }
  paintBytes('sel', p);
  if (p) revealByte(p.s);
}

function paintHover() {
  const h = state.hl;
  for (const n of tree.querySelectorAll('.is-hl')) n.classList.remove('is-hl');
  for (const n of run.querySelectorAll('.seg.is-hl')) n.classList.remove('is-hl');
  if (h) {
    const node = tree.querySelector(`[data-id="${h.id}"]`);
    if (node) node.classList.add('is-hl');
    const seg = run.querySelector(`.seg[data-layer="${h.layer}"]`);
    if (seg) seg.classList.add('is-hl');
  }
  paintBytes('hl', h);
}

// hex ---------------------------------------------------------------------------
const HEX_LIMIT = 4096;
let hexCells = [];   // [hexSpan, asciiSpan] per byte
let painted = { sel: null, hl: null };

function renderHex(data, d, all = false) {
  const hex = $('hex');
  hex.innerHTML = '';
  hexCells = [];
  painted = { sel: null, hl: null };
  const owner = new Array(data.length).fill('data');
  // innermost layer wins: later layers overwrite earlier
  for (const l of d.layers) for (let i = l.start; i < Math.min(l.end, data.length); i++) owner[i] = l.key;
  const n = all ? data.length : Math.min(data.length, HEX_LIMIT);
  const frag = document.createDocumentFragment();
  for (let o = 0; o < n; o += 16) {
    const row = el('div', 'hrow');
    row.append(el('span', 'hoff', o.toString(16).padStart(4, '0')));
    const hb = el('span', 'hbytes');
    const ha = el('span', 'hascii');
    for (let i = o; i < Math.min(n, o + 16); i++) {
      const v = data[i];
      const s1 = el('span', `k-${owner[i]}`, v.toString(16).padStart(2, '0'));
      const printableChar = v >= 32 && v < 127;
      const s2 = el('span', `k-${owner[i]}${printableChar ? '' : ' np'}`, printableChar ? String.fromCharCode(v) : '·');
      s1.dataset.b = s2.dataset.b = String(i);
      hb.append(s1);
      ha.append(s2);
      hexCells.push([s1, s2]);
    }
    row.append(hb, ha);
    frag.append(row);
  }
  hex.append(frag);
  if (n < data.length) {
    const more = el('p', 'hex-more');
    const btn = el('button', '', `Show all ${fmtInt(data.length)} bytes`);
    btn.type = 'button';
    btn.addEventListener('click', () => { renderHex(data, d, true); paintPick(); });
    more.append(document.createTextNode(`Showing the first ${fmtInt(n)} bytes. `), btn);
    hex.append(more);
  }
}

function paintBytes(cls, range) {
  const prev = painted[cls];
  if (prev) for (let i = prev.s; i < Math.min(prev.e, hexCells.length); i++) { hexCells[i][0].classList.remove(cls); hexCells[i][1].classList.remove(cls); }
  if (range) for (let i = range.s; i < Math.min(range.e, hexCells.length); i++) { hexCells[i][0].classList.add(cls); hexCells[i][1].classList.add(cls); }
  painted[cls] = range ? { s: range.s, e: range.e } : null;
}

function revealByte(i) {
  const c = hexCells[i];
  if (!c) return;
  const hex = $('hex');
  const r = c[0].getBoundingClientRect(), hr = hex.getBoundingClientRect();
  if (r.top < hr.top || r.bottom > hr.bottom) hex.scrollTop += r.top - hr.top - hr.height / 3;
}

function deepestAt(b) {
  let best = null;
  for (const f of state.flat) {
    if (b >= f.start && b < f.end && f.end > f.start) {
      if (!best || f.depth > best.depth || (f.depth === best.depth && f.end - f.start <= best.end - best.start)) best = f;
    }
  }
  return best;
}

let hexHoverByte = -1;
const hexEl = $('hex');
hexEl.addEventListener('mouseover', (e) => {
  const s = e.target.closest('[data-b]');
  if (!s) return;
  const b = Number(s.dataset.b);
  hexHoverByte = b;
  const f = deepestAt(b);
  hoverId(f ? f.id : null);
});
hexEl.addEventListener('mouseleave', () => { hexHoverByte = -1; hoverId(null); });
hexEl.addEventListener('click', (e) => {
  const s = e.target.closest('[data-b]');
  if (!s) return;
  const f = deepestAt(Number(s.dataset.b));
  if (f) pickId(f.id, true);
});

function setHexStatus() {
  const st = $('hex-status');
  const show = state.hl || state.pick;
  if (!state.detail) { st.textContent = ''; return; }
  if (hexHoverByte >= 0) {
    const f = deepestAt(hexHoverByte);
    st.textContent = `0x${hexHoverByte.toString(16).padStart(4, '0')} (${hexHoverByte})${f ? ' · ' + f.path : ''}`;
    return;
  }
  if (show) {
    const f = rangeOf(show.id);
    const n = show.e - show.s;
    st.textContent = `${f ? f.path : ''} · ${n ? `bytes ${show.s}–${show.e - 1}` : `at ${show.s}`}`;
    return;
  }
  st.textContent = `${fmtInt(state.cap.frames[state.sel].data.length)} bytes · hover a byte to name it`;
}

// ---------------------------------------------------------------------------
// intake demo: the same component, from a real dissection of the sample

function renderDemo() {
  const layers = [
    { key: 'eth', name: 'Ethernet II', start: 0, end: 14 },
    { key: 'ipv4', name: 'IPv4', start: 14, end: 34 },
    { key: 'tcp', name: 'TCP', start: 34, end: 54 },
    { key: 'tls', name: 'TLS', start: 54, end: 250 },
  ];
  $('demo-run').replaceChildren(...cableSegments(layers, false));
  $('demo-run').className = 'run';
}

// ---------------------------------------------------------------------------
// wiring

const fileInput = $('file-input');
$('open-btn').addEventListener('click', () => fileInput.click());
$('choose-btn').addEventListener('click', () => fileInput.click());
fileInput.addEventListener('change', () => { openFile(fileInput.files[0]); fileInput.value = ''; });
async function openSample() {
  showStatus('<p>Building the sample capture</p><div class="progress"><i></i></div>');
  await new Promise((r) => setTimeout(r, 0));
  try {
    const buf = buildSampleCapture();
    await loadBuffer(buf, 'sample-home-network.pcap (synthetic)', buf.byteLength);
    return true;
  } catch (e) { fail(e); return false; }
}
$('sample-btn').addEventListener('click', openSample);

for (const b of document.querySelectorAll('.nav-item')) b.addEventListener('click', () => showView(b.dataset.view));

let dragDepth = 0;
window.addEventListener('dragenter', (e) => {
  if (![...(e.dataTransfer?.types || [])].includes('Files')) return;
  e.preventDefault();
  dragDepth++;
  app.classList.add('is-dragging');
});
window.addEventListener('dragover', (e) => { if ([...(e.dataTransfer?.types || [])].includes('Files')) e.preventDefault(); });
window.addEventListener('dragleave', () => { dragDepth = Math.max(0, dragDepth - 1); if (!dragDepth) app.classList.remove('is-dragging'); });
window.addEventListener('drop', (e) => {
  e.preventDefault();
  dragDepth = 0;
  app.classList.remove('is-dragging');
  const f = e.dataTransfer?.files?.[0];
  if (f) openFile(f);
});

let filterTimer = 0;
$('filter-input').addEventListener('input', () => {
  clearTimeout(filterTimer);
  filterTimer = setTimeout(applyFilter, 180);
});
$('filter-form').addEventListener('submit', (e) => { e.preventDefault(); clearTimeout(filterTimer); applyFilter(); });
$('filter-input').addEventListener('keydown', (e) => {
  if (e.key === 'Escape') { $('filter-input').value = ''; applyFilter(); }
  if (e.key === 'ArrowDown') { e.preventDefault(); body.focus(); }
});
$('filter-clear').addEventListener('click', () => { $('filter-input').value = ''; applyFilter(); $('filter-input').focus(); });
$('plist-empty-clear').addEventListener('click', () => { $('filter-input').value = ''; applyFilter(); $('filter-input').focus(); });
document.addEventListener('click', (e) => {
  const d = document.querySelector('.syntax[open]');
  if (d && !d.contains(e.target)) d.open = false;
});

document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape') {
    const d = document.querySelector('.syntax[open]');
    if (d) { d.open = false; d.querySelector('summary').focus(); return; }
  }
  if (e.key === '/' && state.view === 'packets' && !$('view-packets').hidden && document.activeElement !== $('filter-input')) {
    e.preventDefault();
    $('filter-input').focus();
    $('filter-input').select();
  }
});

for (const b of document.querySelectorAll('[data-measure]')) {
  b.addEventListener('click', () => {
    state.measure = b.dataset.measure;
    for (const x of document.querySelectorAll('[data-measure]')) x.setAttribute('aria-checked', String(x === b));
    renderMix();
  });
}
for (const b of document.querySelectorAll('[data-timeview]')) {
  b.addEventListener('click', () => {
    const table = b.dataset.timeview === 'table';
    for (const x of document.querySelectorAll('[data-timeview]')) x.setAttribute('aria-checked', String(x === b));
    $('time-chart').hidden = table;
    $('time-table').hidden = !table;
    if (!table) drawTime();
  });
}

const timeCanvas = $('time-canvas');
timeCanvas.addEventListener('mousemove', (e) => {
  const i = timeBinAt(e);
  if (i !== timeHover) { timeHover = i; drawTime(); }
  showTimeTip(e, i);
});
timeCanvas.addEventListener('mouseleave', () => { timeHover = -1; drawTime(); $('time-tip').hidden = true; });
timeCanvas.addEventListener('click', (e) => { const i = timeBinAt(e); if (i >= 0) openTimeBin(i); });

const fieldCanvas = $('field-canvas');
fieldCanvas.addEventListener('mousemove', (e) => {
  const i = fieldIndexAt(e);
  const tip = $('field-tip');
  if (i < 0) { tip.hidden = true; return; }
  const p = state.pk[i];
  tip.innerHTML = '';
  const head = el('div', `tt-row k-${catOf(p)}`);
  head.append(el('i'), el('b', '', `No. ${fmtInt(p.no)} · ${p.label}`));
  tip.append(head, el('div', 'mono', `${p.src} → ${p.dst}`), el('div', '', p.info));
  if (fieldGeo.per > 1) tip.append(el('div', 'mono', `cell holds packets ${p.no}–${Math.min(state.pk.length, p.no + fieldGeo.per - 1)}`));
  placeTip(tip, e, $('field'));
});
fieldCanvas.addEventListener('mouseleave', () => { $('field-tip').hidden = true; });
fieldCanvas.addEventListener('click', (e) => {
  const i = fieldIndexAt(e);
  if (i < 0) return;
  if (state.filterFn && !state.filterFn(state.pk[i])) { $('filter-input').value = ''; applyFilter(); }
  showView('packets');
  selectPacket(i, { focus: true });
});

let resizeRaf = 0;
window.addEventListener('resize', () => {
  cancelAnimationFrame(resizeRaf);
  resizeRaf = requestAnimationFrame(() => {
    if (state.view === 'overview') { drawTime(); drawField(); }
    const before = ROW_H;
    readRowH();
    renderRows(before !== ROW_H);
    if (before !== ROW_H) scrollToSel();
  });
});

renderDemo();

// ?sample opens the synthetic capture straight away; &view=packets&packet=N goes deeper
const params = new URLSearchParams(location.search);
if (params.has('sample')) {
  openSample().then((ok) => {
    if (!ok) return;
    if (params.get('filter')) $('filter-input').value = params.get('filter');
    if (params.get('filter')) applyFilter();
    if (params.get('view') === 'packets') {
      showView('packets');
      const n = Number(params.get('packet'));
      if (n > 0) requestAnimationFrame(() => requestAnimationFrame(() => {
        selectPacket(n - 1, { focus: false });
        if (params.get('field')) pickId(params.get('field'), true);
        if (params.get('pane')) document.querySelector(`.detail-switch [data-pane="${params.get('pane')}"]`)?.click();
      }));
    }
  });
}

// narrow screens show one detail pane at a time
for (const b of document.querySelectorAll('.detail-switch [data-pane]')) {
  b.addEventListener('click', () => {
    $('detail').dataset.pane = b.dataset.pane;
    for (const x of document.querySelectorAll('.detail-switch [data-pane]')) x.setAttribute('aria-checked', String(x === b));
    if (b.dataset.pane === 'bytes' && state.pick) revealByte(state.pick.s);
  });
}
