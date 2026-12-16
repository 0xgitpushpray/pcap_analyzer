# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Stack

Plain static HTML/CSS/JS with native ES modules, no build step. Deployed to GitHub Pages from the repository.

## Users

General-purpose audience who would otherwise reach for Wireshark for a quick look:

- Security analysts and CTF players triaging a capture: which hosts, which protocols, what looks odd.
- Network engineers debugging: handshakes, resets, retransmits, who talks to whom.
- Students and teachers exploring how protocols look on the wire, layer by layer.

Typical scene: someone has a `.pcap` / `.pcapng` file on disk and wants answers in seconds without installing anything.

## Product Purpose

A browser-based packet capture analyzer. Drop a capture, get an overview of the traffic and a packet-level inspector (list, decoded layer tree, raw bytes). Success means a user can go from file to a specific packet's decoded fields faster than launching a desktop tool.

## Positioning

Runs entirely client-side: the capture is parsed in the browser and never uploaded anywhere. Zero install, works from a static URL.

## Capabilities and Constraints

- Input: libpcap (`.pcap`, both byte orders, micro and nanosecond) and `.pcapng`.
- v1 features (confirmed): packet list with filtering, decoded layer tree, hex/ASCII bytes view; overview statistics (protocol mix, traffic over time, top talkers, ports).
- Decoders: Ethernet, Linux SLL, raw IP, ARP, IPv4, IPv6, ICMP/ICMPv6, TCP, UDP, DNS, HTTP (request/response line), TLS (record/handshake, SNI).
- Out of scope for v1 (not confirmed): conversation table, stream follow, artifact/credential extraction.
- No server, no telemetry, no uploads.

## Evidence on Hand

No real user captures, testimonials, or benchmarks. A synthetic sample capture may be generated for demonstration and must be labeled as synthetic.

## Product Principles

1. The file never leaves the machine; say so plainly and make it true.
2. Time to first answer beats feature count.
3. Show the bytes: every decoded field traces back to its raw offset.
4. Legible to learners without slowing down experts.
