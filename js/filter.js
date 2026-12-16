// A small display-filter language.
//   tcp dns !arp            protocol present anywhere in the packet
//   ip.addr==10.0.0.5       also ip.src, ip.dst, host 10.0.0.5
//   port==443 port 53       also tcp.port, udp.port, src.port, dst.port
//   len>1000 len<=60        frame length
//   tcp.flags.syn tcp.flags.rst
//   "free text"             matched against info, addresses and names
// Terms are ANDed; "or" / "||" splits alternatives; "!" or "not" negates.

const PROTO_ALIASES = {
  eth: ['eth'], ethernet: ['eth'], sll: ['sll'],
  ip: ['ipv4', 'ipv6'], ipv4: ['ipv4'], ip4: ['ipv4'], ipv6: ['ipv6'], ip6: ['ipv6'],
  arp: ['arp'], icmp: ['icmp', 'icmpv6'], icmpv6: ['icmpv6'],
  tcp: ['tcp'], udp: ['udp'],
  dns: ['dns'], mdns: ['dns'], http: ['http'], tls: ['tls'], ssl: ['tls'], https: ['tls'],
  dhcp: ['dhcp'], bootp: ['dhcp'], ntp: ['ntp'], ssdp: ['ssdp'], data: ['data'],
};
const FLAG_NAMES = { syn: 'SYN', ack: 'ACK', fin: 'FIN', rst: 'RST', psh: 'PSH', urg: 'URG' };

export class FilterError extends Error {}

export function compileFilter(text) {
  const src = text.trim();
  if (!src) return null;
  const groups = splitOr(tokenize(src));
  const compiled = groups.map((terms) => {
    if (!terms.length) throw new FilterError('Empty side of "or".');
    return terms.map(compileTerm);
  });
  return (p) => compiled.some((terms) => terms.every((t) => t(p)));
}

function tokenize(s) {
  const out = [];
  const re = /\s*("([^"]*)"|\|\||&&|[^\s"]+)/g;
  let m;
  while ((m = re.exec(s))) {
    if (m[2] !== undefined) out.push({ quoted: true, v: m[2] });
    else out.push({ quoted: false, v: m[1] });
  }
  // join "host 1.2.3.4" / "port 80" pairs
  const merged = [];
  for (let i = 0; i < out.length; i++) {
    const t = out[i];
    const low = t.v.toLowerCase();
    if (!t.quoted && ['host', 'port', 'src', 'dst', 'not', '!'].includes(low) && out[i + 1] && low !== 'not' && low !== '!') {
      merged.push({ quoted: false, v: `${low}==${out[i + 1].v}` });
      i++;
    } else merged.push(t);
  }
  return merged;
}

function splitOr(tokens) {
  const groups = [[]];
  for (const t of tokens) {
    const low = t.v.toLowerCase();
    if (!t.quoted && (low === 'or' || low === '||')) groups.push([]);
    else if (!t.quoted && (low === 'and' || low === '&&')) continue;
    else groups[groups.length - 1].push(t);
  }
  // fold "not x" into "!x"
  return groups.map((g) => {
    const r = [];
    for (let i = 0; i < g.length; i++) {
      if (!g[i].quoted && (g[i].v.toLowerCase() === 'not' || g[i].v === '!') && g[i + 1]) {
        r.push({ ...g[i + 1], neg: true });
        i++;
      } else r.push(g[i]);
    }
    return r;
  });
}

function compileTerm(tok) {
  let v = tok.v;
  let neg = !!tok.neg;
  if (!tok.quoted && v.startsWith('!')) { neg = !neg; v = v.slice(1); }
  const fn = tok.quoted ? textMatch(v) : compileBare(v);
  return neg ? (p) => !fn(p) : fn;
}

function textMatch(v) {
  const needle = v.toLowerCase();
  return (p) =>
    p.info.toLowerCase().includes(needle) ||
    p.src.toLowerCase().includes(needle) ||
    p.dst.toLowerCase().includes(needle) ||
    (p.sni && p.sni.toLowerCase().includes(needle)) ||
    (p.httpHost && p.httpHost.toLowerCase().includes(needle)) ||
    (p.dnsName && p.dnsName.toLowerCase().includes(needle));
}

function compileBare(v) {
  const low = v.toLowerCase();
  if (PROTO_ALIASES[low]) {
    const keys = PROTO_ALIASES[low];
    if (low === 'mdns') return (p) => p.keys.includes('dns') && (p.sport === 5353 || p.dport === 5353);
    return (p) => keys.some((k) => p.keys.includes(k));
  }
  const fm = /^tcp\.flags\.(\w+)$/.exec(low);
  if (fm) {
    const f = FLAG_NAMES[fm[1]];
    if (!f) throw new FilterError(`Unknown TCP flag "${fm[1]}". Use syn, ack, fin, rst, psh or urg.`);
    return (p) => p.flags.split(', ').includes(f);
  }
  const m = /^([a-z.]+)\s*(==|!=|>=|<=|>|<|=)\s*(.+)$/i.exec(v);
  if (m) {
    const [, field, op0, raw] = m;
    const op = op0 === '=' ? '==' : op0;
    const f = field.toLowerCase();
    const val = raw.replace(/^"|"$/g, '');
    if (!val || /^[=<>!]/.test(raw)) throw new FilterError(`"${field}" needs a value, for example ${field}==443.`);
    const cmpStr = (a) => (op === '!=' ? a !== val : a === val);
    if (['ip.addr', 'host', 'addr', 'ipv6.addr', 'eth.addr'].includes(f)) {
      return op === '!=' ? (p) => p.src !== val && p.dst !== val : (p) => p.src === val || p.dst === val;
    }
    if (['ip.src', 'src', 'ipv6.src', 'eth.src'].includes(f)) return (p) => cmpStr(p.src);
    if (['ip.dst', 'dst', 'ipv6.dst', 'eth.dst'].includes(f)) return (p) => cmpStr(p.dst);
    if (['port', 'tcp.port', 'udp.port', 'src.port', 'dst.port', 'tcp.srcport', 'tcp.dstport', 'udp.srcport', 'udp.dstport'].includes(f)) {
      const n = Number(val);
      if (!Number.isInteger(n)) throw new FilterError(`"${val}" is not a port number.`);
      const proto = f.startsWith('tcp') ? 'tcp' : f.startsWith('udp') ? 'udp' : null;
      const which = /src/.test(f) ? 's' : /dst/.test(f) ? 'd' : 'b';
      return (p) => {
        if (proto && !p.keys.includes(proto)) return false;
        const hit = which === 's' ? p.sport === n : which === 'd' ? p.dport === n : p.sport === n || p.dport === n;
        return op === '!=' ? !hit && p.sport !== null : hit;
      };
    }
    if (['len', 'frame.len', 'length'].includes(f)) {
      const n = Number(val);
      if (!Number.isFinite(n)) throw new FilterError(`"${val}" is not a number.`);
      return numCmp((p) => p.len, op, n);
    }
    if (['ttl', 'ip.ttl'].includes(f)) return numCmp((p) => p.ttl ?? -1, op, Number(val));
    if (['tls.sni', 'sni', 'tls.handshake.extensions_server_name'].includes(f)) return (p) => cmpStr(p.sni || '');
    if (['dns.qry.name', 'dns.name'].includes(f)) return (p) => cmpStr(p.dnsName || '');
    if (['http.host'].includes(f)) return (p) => cmpStr(p.httpHost || '');
    if (['frame.number', 'no', 'num'].includes(f)) return numCmp((p) => p.no, op, Number(val));
    throw new FilterError(`Unknown field "${field}". Try ip.addr, port, len, ttl, tls.sni, dns.qry.name or a protocol name.`);
  }
  if (/^\d+$/.test(v)) {
    const n = Number(v);
    return (p) => p.sport === n || p.dport === n || p.no === n;
  }
  return textMatch(v);
}

function numCmp(get, op, n) {
  switch (op) {
    case '==': return (p) => get(p) === n;
    case '!=': return (p) => get(p) !== n;
    case '>': return (p) => get(p) > n;
    case '<': return (p) => get(p) < n;
    case '>=': return (p) => get(p) >= n;
    case '<=': return (p) => get(p) <= n;
  }
  return () => false;
}
