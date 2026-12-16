// Reads libpcap (.pcap) and pcapng files into a flat list of frames.
// Each frame keeps a view into the original buffer, so nothing is copied.

export class CaptureError extends Error {}

const PCAP_MAGIC = {
  0xa1b2c3d4: { le: false, nano: false },
  0xd4c3b2a1: { le: true, nano: false },
  0xa1b23c4d: { le: false, nano: true },
  0x4d3cb2a1: { le: true, nano: true },
};

export const LINKTYPES = {
  0: 'BSD loopback',
  1: 'Ethernet',
  12: 'Raw IP',
  14: 'Raw IP',
  101: 'Raw IP',
  108: 'OpenBSD loopback',
  113: 'Linux cooked (SLL)',
  127: '802.11 radiotap',
  228: 'Raw IPv4',
  229: 'Raw IPv6',
  276: 'Linux cooked (SLL2)',
};

export function parseCapture(buffer) {
  if (buffer.byteLength < 24) {
    throw new CaptureError('This file is too small to be a capture. A pcap header alone is 24 bytes.');
  }
  const dv = new DataView(buffer);
  const magicBE = dv.getUint32(0, false);
  if (magicBE === 0x0a0d0d0a) return parsePcapng(buffer, dv);
  const fmt = PCAP_MAGIC[magicBE];
  if (fmt) return parsePcap(buffer, dv, fmt);
  throw new CaptureError(
    'This is not a pcap or pcapng file: the first four bytes do not match either format. ' +
    'Export the capture from Wireshark or tcpdump as .pcap or .pcapng and try again.'
  );
}

function parsePcap(buffer, dv, fmt) {
  const le = fmt.le;
  const major = dv.getUint16(4, le);
  const minor = dv.getUint16(6, le);
  const snaplen = dv.getUint32(16, le);
  const linktype = dv.getUint32(20, le) & 0x0fffffff;
  const frames = [];
  let off = 24;
  let truncatedFile = false;
  const div = fmt.nano ? 1e9 : 1e6;
  while (off + 16 <= buffer.byteLength) {
    const sec = dv.getUint32(off, le);
    const frac = dv.getUint32(off + 4, le);
    const incl = dv.getUint32(off + 8, le);
    const orig = dv.getUint32(off + 12, le);
    off += 16;
    if (incl > 0x4000000 || off + incl > buffer.byteLength) {
      truncatedFile = true;
      break;
    }
    frames.push({
      ts: sec + frac / div,
      data: new Uint8Array(buffer, off, incl),
      origLen: orig,
      linktype,
    });
    off += incl;
  }
  if (off < buffer.byteLength && !truncatedFile) truncatedFile = buffer.byteLength - off > 0;
  return {
    format: `pcap ${major}.${minor}${fmt.nano ? ' (ns)' : ''}`,
    linktypes: [linktype],
    snaplen,
    frames,
    truncatedFile,
  };
}

function parsePcapng(buffer, dv) {
  const frames = [];
  const linktypes = new Set();
  let interfaces = [];
  let le = true;
  let off = 0;
  let truncatedFile = false;
  let version = '';

  while (off + 12 <= buffer.byteLength) {
    const typeBE = dv.getUint32(off, false);
    if (typeBE === 0x0a0d0d0a) {
      const bom = dv.getUint32(off + 8, false);
      if (bom === 0x1a2b3c4d) le = false;
      else if (bom === 0x4d3c2b1a) le = true;
      else throw new CaptureError('The pcapng section header has an unknown byte-order mark.');
      version = `${dv.getUint16(off + 12, le)}.${dv.getUint16(off + 14, le)}`;
      interfaces = [];
    }
    const type = dv.getUint32(off, le);
    const len = dv.getUint32(off + 4, le);
    if (len < 12 || off + len > buffer.byteLength) {
      truncatedFile = true;
      break;
    }
    const body = off + 8;
    if (type === 0x00000001) {
      // Interface Description Block
      const linktype = dv.getUint16(body, le);
      let tsres = 1e6;
      // scan options for if_tsresol (code 9)
      let o = body + 8;
      const end = off + len - 4;
      while (o + 4 <= end) {
        const code = dv.getUint16(o, le);
        const olen = dv.getUint16(o + 2, le);
        if (code === 0) break;
        if (code === 9 && olen >= 1) {
          const v = dv.getUint8(o + 4);
          tsres = v & 0x80 ? Math.pow(2, v & 0x7f) : Math.pow(10, v);
        }
        o += 4 + ((olen + 3) & ~3);
      }
      interfaces.push({ linktype, tsres });
      linktypes.add(linktype);
    } else if (type === 0x00000006 || type === 0x00000002) {
      // Enhanced Packet Block (6) or obsolete Packet Block (2)
      const ifid = type === 6 ? dv.getUint32(body, le) : dv.getUint16(body, le);
      const hi = dv.getUint32(body + 4, le);
      const lo = dv.getUint32(body + 8, le);
      const incl = dv.getUint32(body + 12, le);
      const orig = dv.getUint32(body + 16, le);
      const dataOff = body + 20;
      const iface = interfaces[ifid] || { linktype: 1, tsres: 1e6 };
      if (dataOff + incl <= off + len) {
        frames.push({
          ts: (hi * 4294967296 + lo) / iface.tsres,
          data: new Uint8Array(buffer, dataOff, incl),
          origLen: orig,
          linktype: iface.linktype,
        });
      }
    } else if (type === 0x00000003) {
      // Simple Packet Block
      const iface = interfaces[0] || { linktype: 1, tsres: 1e6 };
      const orig = dv.getUint32(body, le);
      const incl = Math.min(orig, len - 16);
      frames.push({
        ts: frames.length ? frames[frames.length - 1].ts : 0,
        data: new Uint8Array(buffer, body + 4, incl),
        origLen: orig,
        linktype: iface.linktype,
      });
    }
    off += len;
  }
  if (!frames.length && !interfaces.length) {
    throw new CaptureError('The pcapng file has no interface or packet blocks.');
  }
  return {
    format: `pcapng ${version}`,
    linktypes: [...linktypes],
    snaplen: 0,
    frames,
    truncatedFile,
  };
}
