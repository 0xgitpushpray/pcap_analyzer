// Builds a synthetic home-network capture in memory (classic pcap, Ethernet).
// Every address, name and payload here is invented for demonstration.

const enc = new TextEncoder();

function bytes(...parts) {
  const arrs = parts.map((p) => (p instanceof Uint8Array ? p : Array.isArray(p) ? Uint8Array.from(p) : typeof p === 'string' ? enc.encode(p) : p));
  const n = arrs.reduce((a, x) => a + x.length, 0);
  const out = new Uint8Array(n);
  let o = 0;
  for (const a of arrs) { out.set(a, o); o += a.length; }
  return out;
}
const be16 = (v) => [(v >> 8) & 0xff, v & 0xff];
const be32 = (v) => [(v >>> 24) & 0xff, (v >>> 16) & 0xff, (v >>> 8) & 0xff, v & 0xff];
const macB = (s) => s.split(':').map((h) => parseInt(h, 16));
const ip4B = (s) => s.split('.').map(Number);
function ip6B(s) {
  const [l, r] = s.split('::');
  const L = l ? l.split(':') : [], R = r !== undefined && r ? r.split(':') : [];
  const groups = [...L, ...Array(8 - L.length - R.length).fill('0'), ...R];
  return groups.flatMap((g) => be16(parseInt(g, 16)));
}

// deterministic pseudo-random so the sample is identical on every load
let seed = 0x2f6b1c3d;
const rnd = () => ((seed = (seed * 1664525 + 1013904223) >>> 0) / 4294967296);
const rint = (a, b) => a + Math.floor(rnd() * (b - a + 1));
const noise = (n) => Uint8Array.from({ length: n }, () => rint(0, 255));

function csum(b) {
  let s = 0;
  for (let i = 0; i < b.length; i += 2) s += (b[i] << 8) | (b[i + 1] || 0);
  while (s >> 16) s = (s & 0xffff) + (s >> 16);
  return (~s) & 0xffff;
}

const MAC = {
  laptop: 'a4:83:e7:2c:19:0b', gw: '3c:84:6a:91:fe:02', phone: 'f2:18:98:4d:77:a1',
  printer: '00:1b:a9:5e:30:c4', nas: '00:11:32:9a:6e:15', bcast: 'ff:ff:ff:ff:ff:ff',
  mdns: '01:00:5e:00:00:fb', ssdp: '01:00:5e:7f:ff:fa', v6mc: '33:33:ff:2c:19:0b',
};
const IP = {
  laptop: '192.168.1.23', gw: '192.168.1.1', phone: '192.168.1.41', printer: '192.168.1.60', nas: '192.168.1.10',
  dns: '192.168.1.1', web: '93.184.215.14', git: '140.82.121.4', api: '203.0.113.50', cdn: '198.51.100.24', ntp: '162.159.200.1',
};

function eth(dst, src, type, payload) { return bytes(macB(dst), macB(src), be16(type), payload); }
let ipId = 0x3a10;
function ipv4(src, dst, proto, payload, ttl = 64) {
  const h = bytes([0x45, 0], be16(20 + payload.length), be16(ipId++ & 0xffff), [0x40, 0, ttl, proto, 0, 0], ip4B(src), ip4B(dst));
  const c = csum(h);
  h[10] = c >> 8; h[11] = c & 0xff;
  return bytes(h, payload);
}
function udp(sp, dp, payload) { return bytes(be16(sp), be16(dp), be16(8 + payload.length), [0, 0], payload); }
function tcpSeg(sp, dp, seq, ack, flags, payload = new Uint8Array(0), opts = []) {
  const hl = 20 + opts.length;
  return bytes(be16(sp), be16(dp), be32(seq), be32(ack), [(hl / 4) << 4, flags], be16(flags & 0x02 ? 64240 : 501), [0x9c, 0x31, 0, 0], opts, payload);
}
const SYN_OPTS = [2, 4, 0x05, 0xb4, 1, 3, 3, 7, 1, 1, 4, 2];

function dnsName(n) { return bytes(...n.split('.').map((l) => bytes([l.length], l)), [0]); }
const DT = { A: 1, AAAA: 28, CNAME: 5, PTR: 12, TXT: 16, HTTPS: 65 };
function dnsMsg(id, q, qtype, answers = null, rcode = 0) {
  const qr = answers !== null;
  const flags = qr ? 0x8180 | rcode : 0x0100;
  const ans = (answers || []).map(([t, v, ttl]) => {
    let rd;
    if (t === 'A') rd = ip4B(v);
    else if (t === 'AAAA') rd = ip6B(v);
    else rd = dnsName(v);
    return bytes([0xc0, 0x0c], be16(DT[t]), be16(1), be32(ttl), be16(rd.length), rd);
  });
  return bytes(be16(id), be16(flags), be16(1), be16(ans.length), be16(0), be16(0), dnsName(q), be16(DT[qtype]), be16(1), ...ans);
}

function tlsRecord(type, body) { return bytes([type, 3, 3], be16(body.length), body); }
function clientHello(sni, alpn = ['h2', 'http/1.1']) {
  const name = enc.encode(sni);
  const sniExt = bytes(be16(0), be16(name.length + 5), be16(name.length + 3), [0], be16(name.length), name);
  const alpnList = bytes(...alpn.map((p) => bytes([p.length], p)));
  const alpnExt = bytes(be16(16), be16(alpnList.length + 2), be16(alpnList.length), alpnList);
  const sv = bytes(be16(43), be16(5), [4], be16(0x0304), be16(0x0303));
  const groups = bytes(be16(10), be16(6), be16(4), be16(0x001d), be16(0x0017));
  const ks = bytes(be16(51), be16(38), be16(36), be16(0x001d), be16(32), noise(32));
  const exts = bytes(sniExt, alpnExt, sv, groups, ks);
  const suites = [0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9];
  const body = bytes(be16(0x0303), noise(32), [32], noise(32), be16(suites.length * 2), ...suites.map(be16), [1, 0], be16(exts.length), exts);
  return tlsRecord(22, bytes([1], [0, (body.length >> 8) & 0xff, body.length & 0xff], body));
}
function serverHello() {
  const sv = bytes(be16(43), be16(2), be16(0x0304));
  const ks = bytes(be16(51), be16(36), be16(0x001d), be16(32), noise(32));
  const exts = bytes(sv, ks);
  const body = bytes(be16(0x0303), noise(32), [32], noise(32), be16(0x1301), [0], be16(exts.length), exts);
  return bytes(
    tlsRecord(22, bytes([2], [0, (body.length >> 8) & 0xff, body.length & 0xff], body)),
    tlsRecord(20, Uint8Array.from([1])),
    tlsRecord(23, noise(rint(900, 1200)))
  );
}

class Writer {
  constructor() { this.recs = []; this.t = 1765896000.0; }
  at(dt) { this.t += dt; return this; }
  frame(f) {
    const pad = f.length < 60 ? 60 - f.length : 0;
    const data = pad ? bytes(f, new Uint8Array(pad)) : f;
    this.recs.push([this.t, data]);
    this.t += 0.0002 + rnd() * 0.0006;
  }
  build() {
    this.recs.sort((a, b) => a[0] - b[0]);
    const total = 24 + this.recs.reduce((a, [, d]) => a + 16 + d.length, 0);
    const out = new Uint8Array(total);
    const dv = new DataView(out.buffer);
    dv.setUint32(0, 0xa1b2c3d4, true);
    dv.setUint16(4, 2, true); dv.setUint16(6, 4, true);
    dv.setUint32(16, 65535, true); dv.setUint32(20, 1, true);
    let o = 24;
    for (const [t, d] of this.recs) {
      const sec = Math.floor(t);
      dv.setUint32(o, sec, true);
      dv.setUint32(o + 4, Math.round((t - sec) * 1e6), true);
      dv.setUint32(o + 8, d.length, true);
      dv.setUint32(o + 12, d.length, true);
      out.set(d, o + 16);
      o += 16 + d.length;
    }
    return out.buffer;
  }
}

// a TCP conversation between a local host and a remote server, through the gateway
class Conn {
  constructor(w, cMac, cIp, cPort, sIp, sPort, sMac = MAC.gw) {
    Object.assign(this, { w, cMac, cIp, cPort, sIp, sPort, sMac });
    this.cs = rint(1, 0x7fffffff); this.ss = rint(1, 0x7fffffff);
  }
  c(flags, payload = new Uint8Array(0), opts = []) {
    this.w.frame(eth(this.sMac, this.cMac, 0x0800, ipv4(this.cIp, this.sIp, 6, tcpSeg(this.cPort, this.sPort, this.cs, this.ss, flags, payload, opts))));
    this.cs = (this.cs + payload.length + (flags & 0x03 ? 1 : 0)) >>> 0;
  }
  s(flags, payload = new Uint8Array(0), opts = [], ttl = 52) {
    this.w.frame(eth(this.cMac, this.sMac, 0x0800, ipv4(this.sIp, this.cIp, 6, tcpSeg(this.sPort, this.cPort, this.ss, this.cs, flags, payload, opts), ttl)));
    this.ss = (this.ss + payload.length + (flags & 0x03 ? 1 : 0)) >>> 0;
  }
  open() { this.c(0x02, undefined, SYN_OPTS); this.w.at(0.018); this.s(0x12, undefined, SYN_OPTS); this.c(0x10); }
  close() { this.c(0x11); this.w.at(0.02); this.s(0x11); this.c(0x10); }
  download(total, chunk = 1448) {
    let left = total;
    while (left > 0) {
      const n = Math.min(chunk, left);
      this.s(0x10, noiseTls(n));
      left -= n;
      if (rnd() < 0.5) this.c(0x10);
    }
  }
}
function noiseTls(n) { return n > 5 ? bytes([23, 3, 3], be16(n - 5), noise(n - 5)) : noise(n); }

function dnsLookup(w, id, name, type, answers, rcode = 0) {
  const sp = rint(49152, 65000);
  w.frame(eth(MAC.gw, MAC.laptop, 0x0800, ipv4(IP.laptop, IP.dns, 17, udp(sp, 53, dnsMsg(id, name, type)))));
  w.at(0.012 + rnd() * 0.02);
  w.frame(eth(MAC.laptop, MAC.gw, 0x0800, ipv4(IP.dns, IP.laptop, 17, udp(53, sp, dnsMsg(id, name, type, answers, rcode)))));
}

export function buildSampleCapture() {
  seed = 0x2f6b1c3d;
  ipId = 0x3a10;
  const w = new Writer();

  // DHCP handshake as the laptop joins the network
  const xid = 0x5c1e2a77;
  const dhcp = (op, type, yi, src, dst, smac, dmac, sp, dp) => {
    const opts = bytes([0x63, 0x82, 0x53, 0x63, 53, 1, type], type === 1 || type === 3 ? [50, 4, ...ip4B(IP.laptop), 12, 9, ...enc.encode('fieldbook')] : [54, 4, ...ip4B(IP.gw), 51, 4, ...be32(86400), 1, 4, 255, 255, 255, 0, 3, 4, ...ip4B(IP.gw)], [255]);
    const body = bytes([op, 1, 6, 0], be32(xid), [0, 0, 0x80, 0], [0, 0, 0, 0], ip4B(yi), [0, 0, 0, 0], [0, 0, 0, 0], macB(MAC.laptop), new Uint8Array(10), new Uint8Array(192), opts);
    w.frame(eth(dmac, smac, 0x0800, ipv4(src, dst, 17, udp(sp, dp, body), op === 1 ? 64 : 64)));
  };
  dhcp(1, 1, '0.0.0.0', '0.0.0.0', '255.255.255.255', MAC.laptop, MAC.bcast, 68, 67); w.at(0.004);
  dhcp(2, 2, IP.laptop, IP.gw, '255.255.255.255', MAC.gw, MAC.bcast, 67, 68); w.at(0.002);
  dhcp(1, 3, '0.0.0.0', '0.0.0.0', '255.255.255.255', MAC.laptop, MAC.bcast, 68, 67); w.at(0.003);
  dhcp(2, 5, IP.laptop, IP.gw, '255.255.255.255', MAC.gw, MAC.bcast, 67, 68); w.at(0.05);

  // ARP for the gateway
  const arp = (op, sha, spa, tha, tpa, dmac) => w.frame(eth(dmac, sha, 0x0806, bytes(be16(1), be16(0x0800), [6, 4], be16(op), macB(sha), ip4B(spa), macB(tha), ip4B(tpa))));
  arp(1, MAC.laptop, IP.laptop, '00:00:00:00:00:00', IP.gw, MAC.bcast); w.at(0.001);
  arp(2, MAC.gw, IP.gw, MAC.laptop, IP.laptop, MAC.laptop); w.at(0.05);
  arp(1, MAC.laptop, IP.laptop, '00:00:00:00:00:00', IP.laptop, MAC.bcast); w.at(0.2);

  // IPv6 neighbor solicitation (duplicate address detection)
  {
    const tgt = 'fe80::a683:e7ff:fe2c:190b';
    const icmp = bytes([135, 0, 0, 0], [0, 0, 0, 0], ip6B(tgt));
    w.frame(eth(MAC.v6mc, MAC.laptop, 0x86dd, bytes(be32(0x60000000), be16(icmp.length), [58, 255], ip6B('::'), ip6B('ff02::1:ff2c:190b'), icmp)));
    w.at(0.3);
  }

  // NTP sync
  {
    const ntp = (mode) => bytes([(0 << 6) | (4 << 3) | mode, mode === 4 ? 3 : 0, 6, 0xe9], new Uint8Array(36), be32(0xeb0f2c10), be32(rint(0, 0xffffffff)));
    w.frame(eth(MAC.gw, MAC.laptop, 0x0800, ipv4(IP.laptop, IP.ntp, 17, udp(123, 123, ntp(3))))); w.at(0.021);
    w.frame(eth(MAC.laptop, MAC.gw, 0x0800, ipv4(IP.ntp, IP.laptop, 17, udp(123, 123, ntp(4)), 57))); w.at(0.4);
  }

  // Plain HTTP fetch of example.com
  dnsLookup(w, 0x1a2b, 'example.com', 'A', [['A', IP.web, 3600]]); w.at(0.01);
  {
    const c = new Conn(w, MAC.laptop, IP.laptop, 51544, IP.web, 80);
    c.open();
    c.c(0x18, enc.encode('GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: curl/8.11.1\r\nAccept: */*\r\n\r\n'));
    w.at(0.09);
    const html = '<!doctype html>\n<html>\n<head>\n<title>Example Domain</title>\n</head>\n<body>\n<h1>Example Domain</h1>\n<p>This domain is for use in illustrative examples in documents.</p>\n</body>\n</html>\n';
    c.s(0x18, enc.encode(`HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=UTF-8\r\nContent-Length: ${html.length}\r\nCache-Control: max-age=604800\r\nServer: ECS (synthetic)\r\n\r\n${html}`));
    c.c(0x10); w.at(0.3);
    c.close(); w.at(0.6);
  }

  // HTTPS to github.com
  dnsLookup(w, 0x3c4d, 'github.com', 'A', [['A', IP.git, 60]]);
  dnsLookup(w, 0x3c4e, 'github.com', 'AAAA', []); w.at(0.01);
  const git = new Conn(w, MAC.laptop, IP.laptop, 51552, IP.git, 443);
  git.open();
  git.c(0x18, clientHello('github.com')); w.at(0.04);
  git.s(0x18, serverHello()); git.c(0x18, tlsRecord(20, Uint8Array.from([1]))); git.c(0x18, tlsRecord(23, noise(74)));
  git.download(48000);

  // A closed port on the NAS: SYN answered by RST
  w.at(0.8);
  {
    const c = new Conn(w, MAC.laptop, IP.laptop, 51560, IP.nas, 23, MAC.nas);
    c.c(0x02, undefined, SYN_OPTS); w.at(0.001);
    c.s(0x14, undefined, [], 64);
  }
  // SNMP probe to the printer, refused with ICMP port unreachable
  w.at(0.2);
  {
    const probe = ipv4(IP.laptop, IP.printer, 17, udp(53122, 161, bytes([0x30, 0x26, 0x02, 0x01, 0x01], noise(35))));
    w.frame(eth(MAC.printer, MAC.laptop, 0x0800, probe)); w.at(0.002);
    w.frame(eth(MAC.laptop, MAC.printer, 0x0800, ipv4(IP.printer, IP.laptop, 1, bytes([3, 3, 0, 0, 0, 0, 0, 0], probe.subarray(0, 28)))));
  }

  // ping 1.1.1.1
  w.at(0.5);
  for (let i = 1; i <= 4; i++) {
    const payload = bytes(be32(0x6763d1a0 + i), new Uint8Array(4), Uint8Array.from({ length: 48 }, (_, k) => 0x10 + k));
    const mk = (type) => { const m = bytes([type, 0, 0, 0], be16(0x1f3a), be16(i), payload); const c = csum(m); m[2] = c >> 8; m[3] = c & 0xff; return m; };
    w.frame(eth(MAC.gw, MAC.laptop, 0x0800, ipv4(IP.laptop, '1.1.1.1', 1, mk(8)))); w.at(0.011 + rnd() * 0.004);
    w.frame(eth(MAC.laptop, MAC.gw, 0x0800, ipv4('1.1.1.1', IP.laptop, 1, mk(0), 58))); w.at(1.0);
  }

  // A failed lookup and a WPAD probe
  dnsLookup(w, 0x5e6f, 'wpad.home', 'A', [], 3); w.at(0.4);

  // The phone advertises itself on mDNS and searches SSDP
  for (let k = 0; k < 3; k++) {
    w.frame(eth(MAC.mdns, MAC.phone, 0x0800, ipv4(IP.phone, '224.0.0.251', 17, udp(5353, 5353, dnsMsg(0, '_airplay._tcp.local', 'PTR')), 255)));
    w.at(0.1);
    w.frame(eth(MAC.ssdp, MAC.phone, 0x0800, ipv4(IP.phone, '239.255.255.250', 17, udp(rint(50000, 60000), 1900, enc.encode('M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: "ssdp:discover"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n')), 4)));
    w.at(6 + rnd() * 3);
  }

  // Background: a streaming session and an API poller, across ~70 seconds
  w.t -= 20;
  dnsLookup(w, 0x7a01, 'media.example.net', 'A', [['CNAME', 'edge.media.example.net', 300], ['A', IP.cdn, 60]]);
  const media = new Conn(w, MAC.laptop, IP.laptop, 51570, IP.cdn, 443);
  media.open();
  media.c(0x18, clientHello('media.example.net', ['h2'])); w.at(0.03);
  media.s(0x18, serverHello());
  for (let s = 0; s < 14; s++) {
    w.at(3.5 + rnd() * 2);
    media.c(0x18, noiseTls(rint(90, 140)));
    w.at(0.03);
    media.download(rint(14, 46) * 1448);
  }

  w.t -= 62;
  dnsLookup(w, 0x7b10, 'api.example.org', 'A', [['A', IP.api, 120]]);
  const api = new Conn(w, MAC.phone, IP.phone, 40112, IP.api, 443);
  api.open();
  api.c(0x18, clientHello('api.example.org', ['http/1.1'])); w.at(0.05);
  api.s(0x18, serverHello());
  for (let s = 0; s < 18; s++) {
    w.at(3 + rnd() * 1.5);
    api.c(0x18, noiseTls(rint(180, 420)));
    w.at(0.06);
    api.s(0x18, noiseTls(rint(300, 1400)));
    api.c(0x10);
  }
  api.close();

  // NAS backup chatter on the LAN
  w.t -= 50;
  const nas = new Conn(w, MAC.laptop, IP.laptop, 51590, IP.nas, 445, MAC.nas);
  nas.open();
  for (let s = 0; s < 10; s++) {
    w.at(2 + rnd() * 3);
    for (let k = 0; k < rint(6, 16); k++) { nas.c(0x18, noise(1448)); if (k % 2) nas.s(0x10); }
  }
  nas.close();

  git.close();
  media.close();
  return w.build();
}
