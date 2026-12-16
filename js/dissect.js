// Protocol dissectors. Each layer records the byte range it occupies so the
// interface can trace any decoded field back to the raw bytes.

const ETHERTYPES = { 0x0800: 'IPv4', 0x86dd: 'IPv6', 0x0806: 'ARP', 0x8100: '802.1Q VLAN', 0x88cc: 'LLDP', 0x8035: 'RARP', 0x88a8: '802.1ad' };
const IP_PROTOS = { 1: 'ICMP', 2: 'IGMP', 6: 'TCP', 17: 'UDP', 41: 'IPv6', 47: 'GRE', 50: 'ESP', 51: 'AH', 58: 'ICMPv6', 89: 'OSPF', 132: 'SCTP' };
export const PORT_NAMES = {
  20: 'ftp-data', 21: 'ftp', 22: 'ssh', 23: 'telnet', 25: 'smtp', 53: 'dns', 67: 'dhcp', 68: 'dhcp', 69: 'tftp', 80: 'http',
  110: 'pop3', 123: 'ntp', 137: 'netbios-ns', 138: 'netbios-dgm', 139: 'netbios', 143: 'imap', 161: 'snmp', 162: 'snmp-trap',
  389: 'ldap', 443: 'https', 445: 'smb', 465: 'smtps', 514: 'syslog', 587: 'submission', 636: 'ldaps', 853: 'dns-over-tls',
  993: 'imaps', 995: 'pop3s', 1194: 'openvpn', 1433: 'mssql', 1883: 'mqtt', 1900: 'ssdp', 3306: 'mysql', 3389: 'rdp',
  5060: 'sip', 5353: 'mdns', 5355: 'llmnr', 5432: 'postgres', 5900: 'vnc', 6379: 'redis', 8000: 'http-alt', 8080: 'http-alt',
  8443: 'https-alt', 9200: 'elasticsearch', 27017: 'mongodb', 51820: 'wireguard',
};
const DNS_TYPES = { 1: 'A', 2: 'NS', 5: 'CNAME', 6: 'SOA', 12: 'PTR', 15: 'MX', 16: 'TXT', 28: 'AAAA', 33: 'SRV', 41: 'OPT', 47: 'NSEC', 64: 'SVCB', 65: 'HTTPS', 255: 'ANY' };
const DNS_RCODES = ['No error', 'Format error', 'Server failure', 'No such name', 'Not implemented', 'Refused'];
const ICMP_TYPES = { 0: 'Echo reply', 3: 'Destination unreachable', 4: 'Source quench', 5: 'Redirect', 8: 'Echo request', 9: 'Router advertisement', 10: 'Router solicitation', 11: 'Time exceeded', 12: 'Parameter problem', 13: 'Timestamp', 14: 'Timestamp reply' };
const ICMP_UNREACH = ['Net unreachable', 'Host unreachable', 'Protocol unreachable', 'Port unreachable', 'Fragmentation needed', 'Source route failed'];
const ICMP6_TYPES = { 1: 'Destination unreachable', 2: 'Packet too big', 3: 'Time exceeded', 4: 'Parameter problem', 128: 'Echo request', 129: 'Echo reply', 133: 'Router solicitation', 134: 'Router advertisement', 135: 'Neighbor solicitation', 136: 'Neighbor advertisement', 137: 'Redirect', 143: 'Multicast listener report v2' };
const TLS_CONTENT = { 20: 'Change Cipher Spec', 21: 'Alert', 22: 'Handshake', 23: 'Application Data', 24: 'Heartbeat' };
const TLS_HS = { 0: 'Hello Request', 1: 'Client Hello', 2: 'Server Hello', 4: 'New Session Ticket', 8: 'Encrypted Extensions', 11: 'Certificate', 12: 'Server Key Exchange', 13: 'Certificate Request', 14: 'Server Hello Done', 15: 'Certificate Verify', 16: 'Client Key Exchange', 20: 'Finished' };
const TLS_VERSIONS = { 0x0300: 'SSL 3.0', 0x0301: 'TLS 1.0', 0x0302: 'TLS 1.1', 0x0303: 'TLS 1.2', 0x0304: 'TLS 1.3' };
const CIPHERS = {
  0x1301: 'TLS_AES_128_GCM_SHA256', 0x1302: 'TLS_AES_256_GCM_SHA384', 0x1303: 'TLS_CHACHA20_POLY1305_SHA256',
  0xc02b: 'TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256', 0xc02f: 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256',
  0xc02c: 'TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384', 0xc030: 'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384',
  0xcca9: 'TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256', 0xcca8: 'TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256',
  0x009c: 'TLS_RSA_WITH_AES_128_GCM_SHA256', 0x009d: 'TLS_RSA_WITH_AES_256_GCM_SHA384', 0x002f: 'TLS_RSA_WITH_AES_128_CBC_SHA', 0x0035: 'TLS_RSA_WITH_AES_256_CBC_SHA',
};
const TLS_EXT = { 0: 'server_name', 10: 'supported_groups', 11: 'ec_point_formats', 13: 'signature_algorithms', 16: 'application_layer_protocol_negotiation', 23: 'extended_master_secret', 35: 'session_ticket', 43: 'supported_versions', 45: 'psk_key_exchange_modes', 51: 'key_share', 65281: 'renegotiation_info' };
const DHCP_TYPES = { 1: 'Discover', 2: 'Offer', 3: 'Request', 4: 'Decline', 5: 'ACK', 6: 'NAK', 7: 'Release', 8: 'Inform' };
const ARP_OPS = { 1: 'request', 2: 'reply', 3: 'RARP request', 4: 'RARP reply' };

// --- formatting helpers -------------------------------------------------
const hex2 = (n) => n.toString(16).padStart(2, '0');
export const hexN = (n, w) => '0x' + n.toString(16).padStart(w, '0');
export const mac = (b, o) => Array.from(b.subarray(o, o + 6), hex2).join(':');
export const ipv4 = (b, o) => `${b[o]}.${b[o + 1]}.${b[o + 2]}.${b[o + 3]}`;
export function ipv6(b, o) {
  const g = [];
  for (let i = 0; i < 8; i++) g.push(((b[o + i * 2] << 8) | b[o + i * 2 + 1]).toString(16));
  // compress the longest run of zero groups
  let best = -1, bestLen = 0;
  for (let i = 0; i < 8; ) {
    if (g[i] === '0') {
      let j = i;
      while (j < 8 && g[j] === '0') j++;
      if (j - i > bestLen && j - i > 1) { best = i; bestLen = j - i; }
      i = j;
    } else i++;
  }
  if (best < 0) return g.join(':');
  const left = g.slice(0, best).join(':');
  const right = g.slice(best + bestLen).join(':');
  return `${left}::${right}`;
}
const u16 = (b, o) => (b[o] << 8) | b[o + 1];
const u32 = (b, o) => ((b[o] << 24) >>> 0) + ((b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]);
const ascii = (b, s, e) => {
  let out = '';
  for (let i = s; i < e; i++) out += String.fromCharCode(b[i]);
  return out;
};
const printable = (b, s, e) => {
  let out = '';
  for (let i = s; i < e; i++) out += b[i] >= 32 && b[i] < 127 ? String.fromCharCode(b[i]) : '.';
  return out;
};

// --- field tree builder ---------------------------------------------------
class Node {
  constructor(label, value, start, end) {
    this.label = label;
    this.value = value;
    this.start = start;
    this.end = end;
    this.children = null;
  }
  add(label, value, start, len) {
    const n = new Node(label, value, start, start + len);
    (this.children ||= []).push(n);
    return n;
  }
}
const NOOP = { add() { return NOOP; }, children: null };

class Layer {
  constructor(key, name, start, end, full) {
    this.key = key;
    this.name = name;
    this.start = start;
    this.end = end;
    this.summary = '';
    this.fields = full ? [] : null;
  }
  add(label, value, start, len) {
    if (!this.fields) return NOOP;
    const n = new Node(label, value, start, start + len);
    this.fields.push(n);
    return n;
  }
}

// --- main entry -----------------------------------------------------------
/**
 * @param frame {ts, data, origLen, linktype}
 * @param ctx   shared state across packets (TCP initial sequence numbers)
 * @param full  build the field tree (detail view) or only the summary (list)
 */
export function dissect(frame, ctx, full = false) {
  const b = frame.data;
  const pk = {
    layers: [],
    src: '', dst: '', sport: null, dport: null,
    proto: 'data', label: 'Data', info: '', flags: '',
    warn: null,
    len: frame.origLen, caplen: b.length,
  };
  const st = { b, pk, full, ctx };
  try {
    switch (frame.linktype) {
      case 1: ethernet(st, 0); break;
      case 113: sll(st, 0); break;
      case 276: sll2(st, 0); break;
      case 0: case 108: loopback(st, 0); break;
      case 12: case 14: case 101: rawIp(st, 0); break;
      case 228: ipv4Layer(st, 0); break;
      case 229: ipv6Layer(st, 0); break;
      default: data(st, 0, `Unsupported link type ${frame.linktype}`);
    }
  } catch (e) {
    pk.warn = 'Malformed: ' + (e && e.message ? e.message : 'decoder error');
  }
  if (frame.origLen > b.length && !pk.warn) pk.warn = `Captured ${b.length} of ${frame.origLen} bytes (snaplen)`;
  if (!pk.info) pk.info = pk.layers.length ? pk.layers[pk.layers.length - 1].summary : '';
  return pk;
}

function push(st, key, name, start, end) {
  const l = new Layer(key, name, start, Math.min(end, st.b.length), st.full);
  st.pk.layers.push(l);
  st.pk.proto = key;
  st.pk.label = name;
  return l;
}

function need(st, off, n, what) {
  if (off + n > st.b.length) throw new Error(`${what} header cut short at byte ${st.b.length}`);
}

function data(st, off, note) {
  if (off >= st.b.length) return;
  const len = st.b.length - off;
  const prevProto = st.pk.proto, prevLabel = st.pk.label;
  const l = new Layer('data', 'Data', off, st.b.length, st.full);
  st.pk.layers.push(l);
  if (st.pk.layers.length === 1) { st.pk.proto = 'data'; st.pk.label = 'Data'; }
  else { st.pk.proto = prevProto; st.pk.label = prevLabel; }
  l.summary = `${len} byte${len === 1 ? '' : 's'}`;
  l.add('Length', `${len} bytes`, off, len);
  l.add('Text', printable(st.b, off, Math.min(st.b.length, off + 96)) + (len > 96 ? '…' : ''), off, Math.min(len, 96));
  if (note) l.add('Note', note, off, 0);
}

// --- link layer -----------------------------------------------------------
function ethernet(st, o) {
  const b = st.b;
  need(st, o, 14, 'Ethernet');
  let type = u16(b, o + 12);
  let end = o + 14;
  const l = push(st, 'eth', 'Ethernet II', o, end);
  const dst = mac(b, o), src = mac(b, o + 6);
  l.add('Destination', dst + macNote(b, o), o, 6);
  l.add('Source', src, o + 6, 6);
  st.pk.src = src; st.pk.dst = dst;
  while (type === 0x8100 || type === 0x88a8) {
    need(st, end, 4, '802.1Q');
    const tci = u16(b, end);
    l.add('VLAN', `ID ${tci & 0xfff}, priority ${tci >> 13}`, end - 2, 4);
    type = u16(b, end + 2);
    end += 4;
    l.end = end;
  }
  l.add('Type', `${ETHERTYPES[type] || 'Unknown'} (${hexN(type, 4)})`, end - 2, 2);
  l.summary = `${src} → ${dst}`;
  etherNext(st, type, end);
}
function macNote(b, o) {
  if (b[o] === 0xff && b[o + 1] === 0xff && b[o + 2] === 0xff && b[o + 3] === 0xff) return ' (broadcast)';
  if (b[o] & 1) return ' (multicast)';
  return '';
}
function etherNext(st, type, o) {
  if (type === 0x0800) ipv4Layer(st, o);
  else if (type === 0x86dd) ipv6Layer(st, o);
  else if (type === 0x0806) arp(st, o);
  else data(st, o);
}
function sll(st, o) {
  const b = st.b;
  need(st, o, 16, 'Linux cooked');
  const l = push(st, 'sll', 'Linux cooked capture', o, o + 16);
  const pkttype = u16(b, o);
  const types = ['to us', 'broadcast', 'multicast', 'to another host', 'sent by us'];
  l.add('Packet type', types[pkttype] || String(pkttype), o, 2);
  l.add('ARPHRD type', String(u16(b, o + 2)), o + 2, 2);
  const alen = u16(b, o + 4);
  l.add('Address length', String(alen), o + 4, 2);
  if (alen === 6) { l.add('Source', mac(b, o + 6), o + 6, 6); st.pk.src = mac(b, o + 6); }
  const type = u16(b, o + 14);
  l.add('Protocol', `${ETHERTYPES[type] || 'Unknown'} (${hexN(type, 4)})`, o + 14, 2);
  l.summary = types[pkttype] || '';
  etherNext(st, type, o + 16);
}
function sll2(st, o) {
  const b = st.b;
  need(st, o, 20, 'Linux cooked v2');
  const l = push(st, 'sll', 'Linux cooked capture v2', o, o + 20);
  const type = u16(b, o);
  l.add('Protocol', `${ETHERTYPES[type] || 'Unknown'} (${hexN(type, 4)})`, o, 2);
  l.add('Interface index', String(u32(b, o + 4)), o + 4, 4);
  if (b[o + 11] === 6) { l.add('Source', mac(b, o + 12), o + 12, 6); st.pk.src = mac(b, o + 12); }
  etherNext(st, type, o + 20);
}
function loopback(st, o) {
  need(st, o, 4, 'Loopback');
  const l = push(st, 'null', 'Loopback', o, o + 4);
  const b = st.b;
  let fam = b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24);
  if (fam > 0xffff) fam = u32(b, o);
  l.add('Family', String(fam), o, 4);
  if (fam === 2) ipv4Layer(st, o + 4);
  else if (fam === 24 || fam === 28 || fam === 30) ipv6Layer(st, o + 4);
  else data(st, o + 4);
}
function rawIp(st, o) {
  const v = st.b[o] >> 4;
  if (v === 4) ipv4Layer(st, o);
  else if (v === 6) ipv6Layer(st, o);
  else data(st, o);
}

// --- network layer --------------------------------------------------------
function ipv4Layer(st, o) {
  const b = st.b;
  need(st, o, 20, 'IPv4');
  const ihl = (b[o] & 0x0f) * 4;
  if (ihl < 20) throw new Error(`IPv4 header length ${ihl} is below the 20-byte minimum`);
  const total = u16(b, o + 2);
  const l = push(st, 'ipv4', 'IPv4', o, o + ihl);
  l.add('Version', String(b[o] >> 4), o, 1);
  l.add('Header length', `${ihl} bytes`, o, 1);
  l.add('DSCP / ECN', `${b[o + 1] >> 2} / ${b[o + 1] & 3}`, o + 1, 1);
  l.add('Total length', String(total), o + 2, 2);
  l.add('Identification', `${hexN(u16(b, o + 4), 4)} (${u16(b, o + 4)})`, o + 4, 2);
  const fl = u16(b, o + 6);
  const df = !!(fl & 0x4000), mf = !!(fl & 0x2000);
  const fragOff = (fl & 0x1fff) * 8;
  const fn = l.add('Flags', [df && "Don't fragment", mf && 'More fragments'].filter(Boolean).join(', ') || 'None', o + 6, 2);
  fn.add('Don\'t fragment', df ? 'Set' : 'Not set', o + 6, 1);
  fn.add('More fragments', mf ? 'Set' : 'Not set', o + 6, 1);
  l.add('Fragment offset', String(fragOff), o + 6, 2);
  l.add('Time to live', String(b[o + 8]), o + 8, 1);
  const proto = b[o + 9];
  l.add('Protocol', `${IP_PROTOS[proto] || 'Unknown'} (${proto})`, o + 9, 1);
  const ck = u16(b, o + 10);
  const calc = ipChecksum(b, o, ihl);
  l.add('Header checksum', `${hexN(ck, 4)} ${calc === 0 ? '(correct)' : '(incorrect, or offloaded)'}`, o + 10, 2);
  const src = ipv4(b, o + 12), dst = ipv4(b, o + 16);
  l.add('Source', src, o + 12, 4);
  l.add('Destination', dst, o + 16, 4);
  if (ihl > 20) l.add('Options', `${ihl - 20} bytes`, o + 20, ihl - 20);
  st.pk.src = src; st.pk.dst = dst;
  st.pk.ttl = b[o + 8];
  l.summary = `${src} → ${dst}`;
  // the payload ends at total length, not at the frame end (Ethernet padding)
  const payloadEnd = total >= ihl ? Math.min(b.length, o + total) : b.length;
  if (fragOff > 0) {
    l.summary += ` fragment offset ${fragOff}`;
    st.pk.info = `Fragmented IP protocol (proto=${IP_PROTOS[proto] || proto}, off=${fragOff})`;
    data(st, o + ihl);
    trimLast(st, payloadEnd);
    return;
  }
  transport(st, proto, o + ihl, payloadEnd);
}
function trimLast(st, end) {
  const last = st.pk.layers[st.pk.layers.length - 1];
  if (last && last.end > end) last.end = end;
}
function ipChecksum(b, o, len) {
  let sum = 0;
  for (let i = 0; i < len; i += 2) sum += (b[o + i] << 8) | b[o + i + 1];
  while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
  return (~sum) & 0xffff;
}
function ipv6Layer(st, o) {
  const b = st.b;
  need(st, o, 40, 'IPv6');
  const l = push(st, 'ipv6', 'IPv6', o, o + 40);
  const w = u32(b, o);
  l.add('Version', String(w >>> 28), o, 1);
  l.add('Traffic class', hexN((w >>> 20) & 0xff, 2), o, 2);
  l.add('Flow label', hexN(w & 0xfffff, 5), o + 1, 3);
  const plen = u16(b, o + 4);
  l.add('Payload length', String(plen), o + 4, 2);
  let next = b[o + 6];
  l.add('Next header', `${IP_PROTOS[next] || 'Unknown'} (${next})`, o + 6, 1);
  l.add('Hop limit', String(b[o + 7]), o + 7, 1);
  const src = ipv6(b, o + 8), dst = ipv6(b, o + 24);
  l.add('Source', src, o + 8, 16);
  l.add('Destination', dst, o + 24, 16);
  st.pk.src = src; st.pk.dst = dst;
  st.pk.ttl = b[o + 7];
  l.summary = `${src} → ${dst}`;
  let p = o + 40;
  const end = Math.min(b.length, o + 40 + plen || b.length);
  // walk extension headers
  while ([0, 43, 60, 51].includes(next) && p + 2 <= end) {
    const nh = b[p];
    const hlen = next === 51 ? (b[p + 1] + 2) * 4 : (b[p + 1] + 1) * 8;
    l.add('Extension header', `${next === 0 ? 'Hop-by-hop' : next === 43 ? 'Routing' : next === 60 ? 'Destination options' : 'Auth'} (${hlen} bytes)`, p, hlen);
    next = nh; p += hlen; l.end = p;
  }
  if (next === 44 && p + 8 <= end) {
    const fo = u16(b, p + 2) & 0xfff8;
    l.add('Fragment header', `offset ${fo}`, p, 8);
    next = b[p]; p += 8; l.end = p;
    if (fo > 0) { data(st, p); trimLast(st, end); return; }
  }
  transport(st, next, p, end);
}

function arp(st, o) {
  const b = st.b;
  need(st, o, 28, 'ARP');
  const l = push(st, 'arp', 'ARP', o, o + 28);
  const op = u16(b, o + 6);
  l.add('Hardware type', u16(b, o) === 1 ? 'Ethernet (1)' : String(u16(b, o)), o, 2);
  l.add('Protocol type', hexN(u16(b, o + 2), 4), o + 2, 2);
  l.add('Hardware size', String(b[o + 4]), o + 4, 1);
  l.add('Protocol size', String(b[o + 5]), o + 5, 1);
  l.add('Opcode', `${ARP_OPS[op] || 'unknown'} (${op})`, o + 6, 2);
  const sha = mac(b, o + 8), spa = ipv4(b, o + 14), tha = mac(b, o + 18), tpa = ipv4(b, o + 24);
  l.add('Sender MAC', sha, o + 8, 6);
  l.add('Sender IP', spa, o + 14, 4);
  l.add('Target MAC', tha, o + 18, 6);
  l.add('Target IP', tpa, o + 24, 4);
  if (op === 1) l.summary = spa === tpa ? `Gratuitous ARP for ${spa}` : `Who has ${tpa}? Tell ${spa}`;
  else if (op === 2) l.summary = `${spa} is at ${sha}`;
  else l.summary = ARP_OPS[op] || `opcode ${op}`;
}

// --- transport ------------------------------------------------------------
function transport(st, proto, o, end) {
  if (o >= end) return;
  if (proto === 6) tcp(st, o, end);
  else if (proto === 17) udp(st, o, end);
  else if (proto === 1) icmp(st, o, end);
  else if (proto === 58) icmp6(st, o, end);
  else { data(st, o); trimLast(st, end); st.pk.info = `${IP_PROTOS[proto] || 'IP protocol ' + proto}`; }
}

function tcp(st, o, end) {
  const b = st.b;
  need(st, o, 20, 'TCP');
  const sport = u16(b, o), dport = u16(b, o + 2);
  const seq = u32(b, o + 4), ack = u32(b, o + 8);
  const hl = (b[o + 12] >> 4) * 4;
  if (hl < 20) throw new Error(`TCP header length ${hl} is below the 20-byte minimum`);
  const flags = ((b[o + 12] & 1) << 8) | b[o + 13];
  const win = u16(b, o + 14);
  const l = push(st, 'tcp', 'TCP', o, Math.min(o + hl, end));
  st.pk.sport = sport; st.pk.dport = dport;
  l.add('Source port', portLabel(sport), o, 2);
  l.add('Destination port', portLabel(dport), o + 2, 2);
  const names = [];
  const FL = [[0x100, 'NS'], [0x80, 'CWR'], [0x40, 'ECE'], [0x20, 'URG'], [0x10, 'ACK'], [0x08, 'PSH'], [0x04, 'RST'], [0x02, 'SYN'], [0x01, 'FIN']];
  // order in the summary the way people say it
  for (const [bit, n] of [[0x02, 'SYN'], [0x01, 'FIN'], [0x04, 'RST'], [0x08, 'PSH'], [0x10, 'ACK'], [0x20, 'URG'], [0x40, 'ECE'], [0x80, 'CWR']]) if (flags & bit) names.push(n);
  const flagStr = names.join(', ');
  st.pk.flags = flagStr;

  // relative sequence numbers, keyed by direction
  const ctx = st.ctx;
  const kf = `${st.pk.src}:${sport}>${st.pk.dst}:${dport}`;
  const kr = `${st.pk.dst}:${dport}>${st.pk.src}:${sport}`;
  let relSeq = null, relAck = null;
  if (ctx && ctx.fixed) {
    // detail pass: reuse what the in-order summary pass computed
    relSeq = ctx.fixed.relSeq ?? null;
    relAck = ctx.fixed.relAck ?? null;
  } else if (ctx && ctx.isn) {
    // a SYN starts a new connection on this 4-tuple
    if (!ctx.isn.has(kf) || flags & 0x02) ctx.isn.set(kf, seq);
    relSeq = (seq - ctx.isn.get(kf)) >>> 0;
    const risn = ctx.isn.get(kr);
    if (flags & 0x10 && risn !== undefined) relAck = (ack - risn) >>> 0;
  }
  st.pk.relSeq = relSeq;
  st.pk.relAck = relAck;
  const sq = l.add('Sequence number', relSeq !== null ? `${relSeq} (relative)` : String(seq), o + 4, 4);
  sq.add('Raw sequence number', String(seq), o + 4, 4);
  const ak = l.add('Acknowledgment number', flags & 0x10 ? (relAck !== null ? `${relAck} (relative)` : String(ack)) : '0 (not set)', o + 8, 4);
  ak.add('Raw acknowledgment number', String(ack), o + 8, 4);
  l.add('Header length', `${hl} bytes`, o + 12, 1);
  const fn = l.add('Flags', `${hexN(flags, 3)} ${flagStr ? '[' + flagStr + ']' : ''}`, o + 12, 2);
  for (const [bit, n] of FL) fn.add(n, flags & bit ? 'Set' : 'Not set', o + 12, 2);
  l.add('Window', String(win), o + 14, 2);
  l.add('Checksum', hexN(u16(b, o + 16), 4) + ' (unverified)', o + 16, 2);
  l.add('Urgent pointer', String(u16(b, o + 18)), o + 18, 2);
  const opts = [];
  if (hl > 20) {
    const on = l.add('Options', `${hl - 20} bytes`, o + 20, hl - 20);
    let p = o + 20;
    const oe = Math.min(o + hl, b.length);
    while (p < oe) {
      const kind = b[p];
      if (kind === 0) { on.add('End of options', '', p, 1); break; }
      if (kind === 1) { on.add('No-operation', '', p, 1); p++; continue; }
      const len = b[p + 1];
      if (!len || len < 2) break;
      if (kind === 2) { const v = u16(b, p + 2); opts.push(`MSS=${v}`); on.add('Maximum segment size', `${v} bytes`, p, len); }
      else if (kind === 3) { const v = b[p + 2]; opts.push(`WS=${1 << v}`); on.add('Window scale', `${v} (multiply by ${1 << v})`, p, len); }
      else if (kind === 4) { opts.push('SACK_PERM'); on.add('SACK permitted', '', p, len); }
      else if (kind === 5) on.add('SACK', `${(len - 2) / 8} block(s)`, p, len);
      else if (kind === 8) { const v = u32(b, p + 2); opts.push(`TSval=${v}`); on.add('Timestamps', `TSval ${v}, TSecr ${u32(b, p + 6)}`, p, len); }
      else on.add(`Option ${kind}`, `${len} bytes`, p, len);
      p += len;
    }
  }
  const plen = Math.max(0, end - (o + hl));
  st.pk.payloadLen = plen;
  const parts = [`${sport} → ${dport}`];
  if (flagStr) parts.push(`[${flagStr}]`);
  if (relSeq !== null) parts.push(`Seq=${relSeq}`);
  if (flags & 0x10 && relAck !== null) parts.push(`Ack=${relAck}`);
  parts.push(`Win=${win}`, `Len=${plen}`);
  if (opts.length && flags & 0x02) parts.push(...opts.filter((x) => !x.startsWith('TSval')));
  l.summary = parts.join(' ');
  st.pk.info = l.summary;
  if (plen > 0) app(st, 'tcp', sport, dport, o + hl, end);
}

function udp(st, o, end) {
  const b = st.b;
  need(st, o, 8, 'UDP');
  const sport = u16(b, o), dport = u16(b, o + 2), len = u16(b, o + 4);
  const l = push(st, 'udp', 'UDP', o, o + 8);
  st.pk.sport = sport; st.pk.dport = dport;
  l.add('Source port', portLabel(sport), o, 2);
  l.add('Destination port', portLabel(dport), o + 2, 2);
  l.add('Length', String(len), o + 4, 2);
  l.add('Checksum', hexN(u16(b, o + 6), 4) + ' (unverified)', o + 6, 2);
  const pend = len >= 8 ? Math.min(end, o + len) : end;
  l.summary = `${sport} → ${dport} Len=${pend - o - 8}`;
  st.pk.info = l.summary;
  st.pk.payloadLen = pend - o - 8;
  if (pend > o + 8) app(st, 'udp', sport, dport, o + 8, pend);
}

function portLabel(p) {
  return PORT_NAMES[p] ? `${p} (${PORT_NAMES[p]})` : String(p);
}

function icmp(st, o, end) {
  const b = st.b;
  need(st, o, 4, 'ICMP');
  const type = b[o], code = b[o + 1];
  const l = push(st, 'icmp', 'ICMP', o, end);
  let name = ICMP_TYPES[type] || `Type ${type}`;
  l.add('Type', `${type} (${name})`, o, 1);
  let codeText = String(code);
  if (type === 3) codeText += ` (${ICMP_UNREACH[code] || 'unreachable'})`;
  if (type === 11) codeText += code === 0 ? ' (TTL exceeded in transit)' : ' (Fragment reassembly time exceeded)';
  l.add('Code', codeText, o + 1, 1);
  l.add('Checksum', hexN(u16(b, o + 2), 4), o + 2, 2);
  if ((type === 0 || type === 8) && o + 8 <= end) {
    const id = u16(b, o + 4), seq = u16(b, o + 6);
    l.add('Identifier', `${id} (${hexN(id, 4)})`, o + 4, 2);
    l.add('Sequence', String(seq), o + 6, 2);
    if (end > o + 8) l.add('Data', `${end - o - 8} bytes`, o + 8, end - o - 8);
    name += ` id=${hexN(id, 4)}, seq=${seq}, ttl=${st.pk.ttl}`;
  } else if (end > o + 8) {
    l.add('Original datagram', `${end - o - 8} bytes`, o + 8, end - o - 8);
    if (type === 3 && o + 28 <= end) name += `: ${ICMP_UNREACH[code] || 'unreachable'}`;
  }
  l.summary = name;
  st.pk.info = name;
}

function icmp6(st, o, end) {
  const b = st.b;
  need(st, o, 4, 'ICMPv6');
  const type = b[o], code = b[o + 1];
  const l = push(st, 'icmpv6', 'ICMPv6', o, end);
  let name = ICMP6_TYPES[type] || `Type ${type}`;
  l.add('Type', `${type} (${name})`, o, 1);
  l.add('Code', String(code), o + 1, 1);
  l.add('Checksum', hexN(u16(b, o + 2), 4), o + 2, 2);
  if ((type === 128 || type === 129) && o + 8 <= end) {
    const id = u16(b, o + 4), seq = u16(b, o + 6);
    l.add('Identifier', hexN(id, 4), o + 4, 2);
    l.add('Sequence', String(seq), o + 6, 2);
    name += ` id=${hexN(id, 4)}, seq=${seq}`;
  } else if ((type === 135 || type === 136) && o + 24 <= end) {
    const t = ipv6(b, o + 8);
    l.add('Target address', t, o + 8, 16);
    name += type === 135 ? ` for ${t}` : ` ${t}`;
  }
  l.summary = name;
  st.pk.info = name;
}

// --- application ----------------------------------------------------------
const HTTP_METHODS = ['GET ', 'POST', 'PUT ', 'HEAD', 'DELE', 'OPTI', 'PATC', 'CONN', 'TRAC', 'HTTP'];

function app(st, l4, sport, dport, o, end) {
  const b = st.b;
  const has = (p) => sport === p || dport === p;
  try {
    if (l4 === 'udp') {
      if (has(53) || has(5353) || has(5355)) return dns(st, o, end, has(5353) ? 'mdns' : has(5355) ? 'llmnr' : 'dns');
      if (has(67) || has(68)) return dhcp(st, o, end);
      if (has(123)) return ntp(st, o, end);
      if (has(1900)) return ssdp(st, o, end);
    } else {
      if (has(53) && end - o > 14) return dns(st, o + 2, end, 'dns', o);
      const head = ascii(b, o, Math.min(end, o + 4));
      if (HTTP_METHODS.includes(head)) return http(st, o, end);
      if (b[o] >= 20 && b[o] <= 24 && b[o + 1] === 3 && b[o + 2] <= 4) return tls(st, o, end);
      if (has(80) || has(8080) || has(8000)) { data(st, o); trimLast(st, end); st.pk.info = `${st.pk.info} [HTTP continuation]`; return; }
    }
  } catch (e) {
    // fall through to raw data on a bad application header
    st.pk.layers = st.pk.layers.filter((x) => x.start < o);
    const last = st.pk.layers[st.pk.layers.length - 1];
    st.pk.proto = last ? last.key : 'data';
    st.pk.label = last ? last.name : 'Data';
    st.pk.warn = `Malformed application data: ${e.message}`;
  }
  data(st, o);
  trimLast(st, end);
}

function dnsName(b, o, base, depth = 0) {
  // returns [name, bytesConsumedAtOriginalPosition]
  const labels = [];
  let p = o, consumed = 0, jumped = false;
  for (let guard = 0; guard < 128; guard++) {
    if (p >= b.length) throw new Error('DNS name runs past the packet');
    const len = b[p];
    if (len === 0) { if (!jumped) consumed = p - o + 1; break; }
    if ((len & 0xc0) === 0xc0) {
      const ptr = ((len & 0x3f) << 8) | b[p + 1];
      if (!jumped) consumed = p - o + 2;
      jumped = true;
      if (depth > 10) throw new Error('DNS compression loop');
      p = base + ptr;
      depth++;
      continue;
    }
    labels.push(ascii(b, p + 1, p + 1 + len));
    p += len + 1;
  }
  return [labels.join('.') || '<root>', consumed];
}

function dns(st, o, end, key, lenPrefix) {
  const b = st.b;
  if (end - o < 12) throw new Error('DNS header shorter than 12 bytes');
  const name = key === 'mdns' ? 'mDNS' : key === 'llmnr' ? 'LLMNR' : 'DNS';
  const l = push(st, 'dns', name, lenPrefix ?? o, end);
  const base = o;
  if (lenPrefix !== undefined) l.add('Length (TCP)', String(u16(b, lenPrefix)), lenPrefix, 2);
  const id = u16(b, o), fl = u16(b, o + 2);
  const qr = fl >> 15, opcode = (fl >> 11) & 0xf, rcode = fl & 0xf;
  const qd = u16(b, o + 4), an = u16(b, o + 6), ns = u16(b, o + 8), ar = u16(b, o + 10);
  l.add('Transaction ID', hexN(id, 4), o, 2);
  const fn = l.add('Flags', `${hexN(fl, 4)} ${qr ? 'Response' : 'Query'}${rcode ? ', ' + (DNS_RCODES[rcode] || 'rcode ' + rcode) : ''}`, o + 2, 2);
  fn.add('Response', qr ? 'Message is a response' : 'Message is a query', o + 2, 2);
  fn.add('Opcode', opcode === 0 ? 'Standard query (0)' : String(opcode), o + 2, 2);
  if (qr) fn.add('Authoritative', fl & 0x400 ? 'Yes' : 'No', o + 2, 2);
  fn.add('Truncated', fl & 0x200 ? 'Yes' : 'No', o + 2, 2);
  fn.add('Recursion desired', fl & 0x100 ? 'Yes' : 'No', o + 2, 2);
  if (qr) fn.add('Recursion available', fl & 0x80 ? 'Yes' : 'No', o + 2, 2);
  if (qr) fn.add('Reply code', `${DNS_RCODES[rcode] || 'Unknown'} (${rcode})`, o + 2, 2);
  l.add('Questions', String(qd), o + 4, 2);
  l.add('Answer RRs', String(an), o + 6, 2);
  l.add('Authority RRs', String(ns), o + 8, 2);
  l.add('Additional RRs', String(ar), o + 10, 2);
  let p = o + 12;
  const qs = [];
  const qn = qd ? l.add('Queries', '', p, 0) : null;
  for (let i = 0; i < qd && p < end; i++) {
    const [n, c] = dnsName(b, p, base);
    const t = u16(b, p + c), cls = u16(b, p + c + 2);
    const tn = DNS_TYPES[t] || `TYPE${t}`;
    qs.push(`${tn} ${n}`);
    const q = qn.add(n, `type ${tn}, class ${(cls & 0x7fff) === 1 ? 'IN' : cls}`, p, c + 4);
    q.add('Name', n, p, c);
    q.add('Type', `${tn} (${t})`, p + c, 2);
    q.add('Class', (cls & 0x7fff) === 1 ? 'IN (1)' : String(cls), p + c + 2, 2);
    p += c + 4;
  }
  if (qn) qn.end = p;
  const ans = [];
  const sections = [['Answers', an], ['Authoritative nameservers', ns], ['Additional records', ar]];
  for (const [title, count] of sections) {
    if (!count) continue;
    const sn = l.add(title, '', p, 0);
    for (let i = 0; i < count && p + 10 < end; i++) {
      const [n, c] = dnsName(b, p, base);
      const t = u16(b, p + c), ttl = u32(b, p + c + 4), rdl = u16(b, p + c + 8);
      const rd = p + c + 10;
      const tn = DNS_TYPES[t] || `TYPE${t}`;
      let val = `${rdl} bytes`;
      if (t === 1 && rdl === 4) val = ipv4(b, rd);
      else if (t === 28 && rdl === 16) val = ipv6(b, rd);
      else if (t === 5 || t === 2 || t === 12) val = dnsName(b, rd, base)[0];
      else if (t === 15) val = `${u16(b, rd)} ${dnsName(b, rd + 2, base)[0]}`;
      else if (t === 16) val = '"' + printable(b, rd + 1, Math.min(rd + 1 + b[rd], end)) + '"';
      else if (t === 41) val = `UDP payload size ${u16(b, p + c + 2)}`;
      if (title === 'Answers') ans.push(`${tn} ${val}`);
      const r = sn.add(n, `${tn} ${val}${t === 41 ? '' : `, TTL ${ttl}`}`, p, c + 10 + rdl);
      r.add('Name', n, p, c);
      r.add('Type', `${tn} (${t})`, p + c, 2);
      if (t !== 41) r.add('Time to live', `${ttl} s`, p + c + 4, 4);
      r.add('Data length', String(rdl), p + c + 8, 2);
      r.add(tn, val, rd, rdl);
      p = rd + rdl;
    }
    sn.end = p;
  }
  let s = `${opcode === 0 ? 'Standard query' : 'Query'}${qr ? ' response' : ''} ${hexN(id, 4)} ${qs.join(', ')}`;
  if (qr && rcode) s += ` ${DNS_RCODES[rcode] || 'rcode ' + rcode}`;
  if (ans.length) s += ` ${ans.slice(0, 4).join(' ')}${ans.length > 4 ? ' …' : ''}`;
  l.summary = s;
  st.pk.info = s;
  st.pk.dnsName = qs.length ? qs[0].split(' ').slice(1).join(' ') : null;
}

function http(st, o, end) {
  const b = st.b;
  const l = push(st, 'http', 'HTTP', o, end);
  let p = o;
  let first = null;
  let headerEnd = end;
  while (p < end) {
    let e = p;
    while (e < end && b[e] !== 0x0a) e++;
    const lineEnd = e < end ? e + 1 : e;
    let line = ascii(b, p, e);
    if (line.endsWith('\r')) line = line.slice(0, -1);
    if (first === null) {
      first = line;
      l.add(line.startsWith('HTTP/') ? 'Status line' : 'Request line', line, p, lineEnd - p);
    } else if (line === '') {
      headerEnd = lineEnd;
      break;
    } else {
      const c = line.indexOf(':');
      if (c > 0) l.add(line.slice(0, c), line.slice(c + 1).trim(), p, lineEnd - p);
      else l.add('Header', line, p, lineEnd - p);
      if (/^host$/i.test(line.slice(0, c))) st.pk.httpHost = line.slice(c + 1).trim();
    }
    p = lineEnd;
  }
  if (headerEnd < end) l.add('Body', `${end - headerEnd} bytes: ${printable(b, headerEnd, Math.min(end, headerEnd + 64))}${end - headerEnd > 64 ? '…' : ''}`, headerEnd, end - headerEnd);
  l.summary = first || 'HTTP';
  st.pk.info = first || 'HTTP';
}

function tls(st, o, end) {
  const b = st.b;
  const l = push(st, 'tls', 'TLS', o, end);
  let p = o;
  const descr = [];
  while (p + 5 <= end) {
    const ct = b[p], ver = u16(b, p + 1), len = u16(b, p + 3);
    if (!TLS_CONTENT[ct] || b[p + 1] !== 3) break;
    const recEnd = Math.min(end, p + 5 + len);
    const rn = l.add(`${TLS_VERSIONS[ver] || hexN(ver, 4)} record`, `${TLS_CONTENT[ct]}, ${len} bytes`, p, recEnd - p);
    rn.add('Content type', `${TLS_CONTENT[ct]} (${ct})`, p, 1);
    rn.add('Version', `${TLS_VERSIONS[ver] || 'Unknown'} (${hexN(ver, 4)})`, p + 1, 2);
    rn.add('Length', String(len), p + 3, 2);
    if (ct === 22 && p + 9 <= recEnd) {
      const ht = b[p + 5];
      const hlen = (b[p + 6] << 16) | (b[p + 7] << 8) | b[p + 8];
      // handshake may be encrypted (TLS 1.3 after ServerHello): a sane type and length means plaintext
      if (TLS_HS[ht] !== undefined && hlen <= len - 4) {
        const hn = rn.add('Handshake', TLS_HS[ht], p + 5, Math.min(hlen + 4, recEnd - p - 5));
        let d = TLS_HS[ht];
        if (ht === 1 || ht === 2) d += hello(b, p + 9, Math.min(recEnd, p + 9 + hlen), ht, hn, st);
        descr.push(d);
      } else descr.push('Encrypted Handshake Message');
    } else if (ct === 21 && p + 7 <= recEnd && len === 2) {
      rn.add('Alert', `level ${b[p + 5]}, description ${b[p + 6]}`, p + 5, 2);
      descr.push('Alert');
    } else {
      descr.push(TLS_CONTENT[ct]);
    }
    p = p + 5 + len;
  }
  if (p < end && p > o && p + 5 > end) l.add('Continuation', `${end - p} bytes`, p, end - p);
  const uniq = [...new Set(descr)];
  l.summary = uniq.join(', ') || 'TLS segment';
  st.pk.info = l.summary;
}

function hello(b, o, end, ht, node, st) {
  let note = '';
  const ver = u16(b, o);
  node.add('Version', `${TLS_VERSIONS[ver] || hexN(ver, 4)}`, o, 2);
  node.add('Random', Array.from(b.subarray(o + 2, o + 34), hex2).join(''), o + 2, 32);
  let p = o + 34;
  const sidLen = b[p];
  node.add('Session ID', sidLen ? `${sidLen} bytes` : 'empty', p, 1 + sidLen);
  p += 1 + sidLen;
  if (ht === 1) {
    const csLen = u16(b, p);
    const cs = node.add('Cipher suites', `${csLen / 2} suites`, p, 2 + csLen);
    for (let i = 0; i < csLen && i < 120; i += 2) {
      const c = u16(b, p + 2 + i);
      cs.add(hexN(c, 4), CIPHERS[c] || ((c & 0x0f0f) === 0x0a0a ? 'GREASE' : 'Unknown'), p + 2 + i, 2);
    }
    p += 2 + csLen;
    const cmLen = b[p];
    node.add('Compression methods', String(cmLen), p, 1 + cmLen);
    p += 1 + cmLen;
  } else {
    const c = u16(b, p);
    node.add('Cipher suite', `${CIPHERS[c] || 'Unknown'} (${hexN(c, 4)})`, p, 2);
    note = `, ${CIPHERS[c] || hexN(c, 4)}`;
    p += 3;
  }
  if (p + 2 > end) return note;
  const extLen = u16(b, p);
  const en = node.add('Extensions', `${extLen} bytes`, p, 2 + extLen);
  p += 2;
  const extEnd = Math.min(end, p + extLen);
  while (p + 4 <= extEnd) {
    const t = u16(b, p), l = u16(b, p + 2);
    const tn = TLS_EXT[t] || ((t & 0x0f0f) === 0x0a0a ? 'GREASE' : `extension ${t}`);
    let v = `${l} bytes`;
    if (t === 0 && l > 5) {
      const nl = u16(b, p + 7);
      v = ascii(b, p + 9, p + 9 + nl);
      st.pk.sni = v;
      note = ` (SNI=${v})`;
    } else if (t === 16 && l > 2) {
      const protos = [];
      let q = p + 6;
      while (q < p + 4 + l) { const pl = b[q]; protos.push(ascii(b, q + 1, q + 1 + pl)); q += pl + 1; }
      v = protos.join(', ');
    } else if (t === 43) {
      const vs = [];
      if (ht === 1) for (let q = p + 5; q < p + 4 + l; q += 2) { const x = u16(b, q); if (TLS_VERSIONS[x]) vs.push(TLS_VERSIONS[x]); }
      else if (l === 2) vs.push(TLS_VERSIONS[u16(b, p + 4)] || '');
      v = vs.join(', ');
      if (ht === 2 && vs[0]) note += `, ${vs[0]}`;
    }
    en.add(tn, v, p, 4 + l);
    p += 4 + l;
  }
  return note;
}

function dhcp(st, o, end) {
  const b = st.b;
  if (end - o < 240) throw new Error('DHCP message shorter than 240 bytes');
  const l = push(st, 'dhcp', 'DHCP', o, end);
  const op = b[o];
  const xid = u32(b, o + 4);
  l.add('Message type', op === 1 ? 'Boot request (1)' : 'Boot reply (2)', o, 1);
  l.add('Transaction ID', hexN(xid, 8), o + 4, 4);
  l.add('Client IP', ipv4(b, o + 12), o + 12, 4);
  l.add('Your (client) IP', ipv4(b, o + 16), o + 16, 4);
  l.add('Server IP', ipv4(b, o + 20), o + 20, 4);
  l.add('Client MAC', mac(b, o + 28), o + 28, 6);
  let p = o + 240, kind = '';
  const on = l.add('Options', '', p, end - p);
  while (p < end && b[p] !== 255) {
    if (b[p] === 0) { p++; continue; }
    const code = b[p], len = b[p + 1];
    let v = `${len} bytes`;
    if (code === 53) { kind = DHCP_TYPES[b[p + 2]] || ''; v = kind; }
    else if ((code === 50 || code === 54 || code === 1 || code === 3) && len >= 4) v = ipv4(b, p + 2);
    else if (code === 12) v = ascii(b, p + 2, p + 2 + len);
    else if (code === 51) v = `${u32(b, p + 2)} s`;
    const names = { 1: 'Subnet mask', 3: 'Router', 6: 'DNS servers', 12: 'Host name', 50: 'Requested IP', 51: 'Lease time', 53: 'DHCP message type', 54: 'Server identifier', 55: 'Parameter request list', 61: 'Client identifier' };
    on.add(names[code] || `Option ${code}`, v, p, 2 + len);
    p += 2 + len;
  }
  l.summary = `DHCP ${kind || (op === 1 ? 'Request' : 'Reply')} - Transaction ID ${hexN(xid, 8)}`;
  st.pk.info = l.summary;
}

function ntp(st, o, end) {
  const b = st.b;
  if (end - o < 48) throw new Error('NTP message shorter than 48 bytes');
  const l = push(st, 'ntp', 'NTP', o, end);
  const li = b[o] >> 6, vn = (b[o] >> 3) & 7, mode = b[o] & 7;
  const modes = ['reserved', 'symmetric active', 'symmetric passive', 'client', 'server', 'broadcast', 'control', 'private'];
  l.add('Leap indicator', String(li), o, 1);
  l.add('Version', String(vn), o, 1);
  l.add('Mode', `${modes[mode]} (${mode})`, o, 1);
  l.add('Stratum', String(b[o + 1]), o + 1, 1);
  l.add('Poll', String(b[o + 2]), o + 2, 1);
  l.add('Transmit timestamp', `${u32(b, o + 40)}.${u32(b, o + 44)}`, o + 40, 8);
  l.summary = `NTP version ${vn}, ${modes[mode]}`;
  st.pk.info = l.summary;
}

function ssdp(st, o, end) {
  const b = st.b;
  const head = ascii(b, o, Math.min(end, o + 8));
  if (!/^(M-SEARCH|NOTIFY|HTTP\/)/.test(head)) throw new Error('not SSDP');
  http(st, o, end);
  const l = st.pk.layers[st.pk.layers.length - 1];
  l.key = 'ssdp'; l.name = 'SSDP';
  st.pk.proto = 'ssdp'; st.pk.label = 'SSDP';
}
