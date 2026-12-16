# pcap analyzer

Open a packet capture in your browser and read it: protocol overview, packet list, decoded layers and raw bytes.

**Live:** https://0xgitpushpray.github.io/pcap_analyzer/

The capture is parsed in the browser tab. Nothing is uploaded, and the page makes no network requests after it loads.

## What it does

- Reads **pcap** (both byte orders, micro- and nanosecond timestamps) and **pcapng** files.
- **Overview:** capture facts, protocol mix by packets or bytes, traffic over time, top talkers, top ports, and a grid with one cell per packet. Select anything there to list the matching packets.
- **Packets:** a filterable, sortable list that stays fast on large captures; the selected packet drawn as a *cable run* (one segment per protocol layer, sized by its bytes); a decoded field tree; and a hex/ASCII view. Hovering or selecting a field, a layer or a byte highlights the same byte range in all three.
- **Decoders:** Ethernet (with VLAN tags), Linux cooked capture v1/v2, BSD loopback, raw IP, ARP, IPv4, IPv6, ICMP, ICMPv6, TCP (relative sequence numbers, options), UDP, DNS/mDNS/LLMNR, HTTP/1.x, TLS records and handshakes (SNI, ALPN, cipher suites), DHCP, NTP and SSDP.

There is a built-in **sample capture** of synthetic home-network traffic, so you can try it without a file of your own. Open it directly with [`?sample`](https://0xgitpushpray.github.io/pcap_analyzer/?sample).

## Filter syntax

| Example | Meaning |
|---|---|
| `tcp`, `dns`, `tls` | Protocol anywhere in the packet |
| `!arp`, `not icmp` | Exclude |
| `ip.addr==10.0.0.5`, `ip.src==…`, `ip.dst==…`, `host 10.0.0.5` | Address match |
| `port 443`, `tcp.port==443`, `udp.port==53` | Port match |
| `len>1000`, `ttl<64`, `no>=100` | Numeric comparisons |
| `tcp.flags.syn`, `tcp.flags.rst` | TCP flag set |
| `tls.sni==github.com`, `dns.qry.name==example.com`, `http.host==…` | Names |
| `"example"` | Text in info, addresses or names |
| `dns or icmp` | Terms are ANDed unless joined by `or` |

Keyboard: `/` focuses the filter, arrow keys or `j`/`k` move through packets, `Esc` clears the filter.

## Run locally

No build step. Serve the folder with any static file server, for example:

```sh
python -m http.server 8000
```

Then open http://localhost:8000. (Opening `index.html` straight from disk will not work, because browsers block ES modules on `file://`.)

## Layout

```
index.html        page shell
css/app.css       styles
js/app.js         interface: views, list, charts, highlighting
js/capture.js     pcap / pcapng reader
js/dissect.js     protocol decoders
js/filter.js      display filter language
js/sample.js      synthetic sample capture
fonts/            Barlow, Barlow Condensed and JetBrains Mono (SIL Open Font License)
```

## Limits

- Checksums are shown but TCP/UDP checksums are not verified.
- TCP streams are not reassembled. HTTP and TLS are decoded per segment.
- Very large captures are limited by browser memory. The whole file is read into memory.
