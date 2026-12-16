---
name: pcap analyzer
description: A browser packet-capture reader drawn in the language of racks, patch cables and label-maker tape.
colors:
  rack-graphite: "#24272b"
  rack-graphite-raised: "#2e3236"
  rack-graphite-active: "#3a3f44"
  rail-ink: "#e9ebe6"
  rail-mute: "#a3a9ae"
  powder-coat: "#e2e5e1"
  panel: "#f6f7f4"
  panel-sunk: "#eceee9"
  line: "#cdd1cb"
  line-strong: "#b9beb8"
  ink: "#17191b"
  ink-2: "#464c51"
  ink-3: "#5f666c"
  tape-white: "#fbfbf7"
  tape-ink: "#141618"
  signal-yellow: "#f2d21b"
  signal-ink: "#141100"
  jacket-link: "#3a3f45"
  jacket-ip: "#8c949b"
  jacket-arp: "#5d6b7a"
  jacket-tcp: "#2a62c9"
  jacket-tls: "#00939e"
  jacket-http: "#d4691a"
  jacket-udp: "#1f9457"
  jacket-dns: "#7b4bc4"
  jacket-icmp: "#cf3a32"
  jacket-other: "#b84fb0"
  jacket-data: "#e7e9e4"
  danger: "#b3261e"
typography:
  display:
    fontFamily: "'Barlow Condensed', 'Arial Narrow', sans-serif"
    fontSize: "clamp(38px, 5vw, 56px)"
    fontWeight: 700
    lineHeight: 1
  headline:
    fontFamily: "'Barlow Condensed', 'Arial Narrow', sans-serif"
    fontSize: "34px"
    fontWeight: 700
    lineHeight: 1
  title:
    fontFamily: "'Barlow Condensed', 'Arial Narrow', sans-serif"
    fontSize: "20px"
    fontWeight: 600
    lineHeight: 1.1
  body:
    fontFamily: "Barlow, system-ui, sans-serif"
    fontSize: "14px"
    fontWeight: 400
    lineHeight: 1.45
  label:
    fontFamily: "'Barlow Condensed', 'Arial Narrow', sans-serif"
    fontSize: "12px"
    fontWeight: 700
    letterSpacing: "0.07em"
  data:
    fontFamily: "'JetBrains Mono', ui-monospace, monospace"
    fontSize: "12.5px"
    fontWeight: 400
    lineHeight: 1.6
rounded:
  tape: "2px"
  sm: "4px"
  cable-end: "6px"
spacing:
  xs: "4px"
  sm: "8px"
  md: "12px"
  lg: "20px"
  xl: "32px"
components:
  button-primary:
    backgroundColor: "{colors.rack-graphite}"
    textColor: "#ffffff"
    rounded: "{rounded.sm}"
    height: "40px"
    padding: "0 16px"
  button-primary-hover:
    backgroundColor: "{colors.rack-graphite-active}"
  button-secondary:
    backgroundColor: "{colors.panel}"
    textColor: "{colors.ink}"
    rounded: "{rounded.sm}"
    height: "40px"
    padding: "0 16px"
  tape-label:
    backgroundColor: "{colors.tape-white}"
    textColor: "{colors.tape-ink}"
    typography: "{typography.label}"
    rounded: "{rounded.tape}"
    padding: "2px 6px 1px"
  tape-label-selected:
    backgroundColor: "{colors.signal-yellow}"
    textColor: "{colors.signal-ink}"
  packet-row:
    height: "28px"
    padding: "0 20px"
  packet-row-selected:
    backgroundColor: "{colors.signal-yellow}"
    textColor: "{colors.signal-ink}"
  nav-item-active:
    backgroundColor: "{colors.rack-graphite-active}"
    textColor: "#ffffff"
    rounded: "{rounded.sm}"
---

# Design System: pcap analyzer

## Overview

**Creative North Star: "The Patch Panel"**

The interface borrows how networks are labelled in the physical world: graphite rack steel, light powder-coated panels, colour-coded cable jackets and white label-maker tape. It lends the product four things only: type, palette, density and one signature move. Layout, navigation and controls stay those of a standard data tool, so anyone who has used a packet analyzer knows where everything is.

The signature move is the **cable run**. Every packet is drawn as a run of cable, one jacket-coloured segment per protocol layer, sized by the bytes that layer occupies, with a tape label wrapped on each segment. It appears at full size for the selected packet, as a 7px strip in every list row, and as one long cable for the capture's protocol mix.

Density is high and calm. Data is set in mono, labels in a condensed industrial face, and colour always carries a job: a protocol's identity, or the current selection.

**Key Characteristics:**
- Graphite rail shell, powder-coat work ground, white panels.
- Protocol identity by cable-jacket colour, always paired with a tape label (never colour alone).
- Signal yellow is the selection and nothing else.
- Flat cables. No gradients, no sheen.

## Colors

Restrained neutrals from rack steel and powder coat, with a categorical set of cable jackets and one reserved signal.

### Primary
- **Rack Graphite** (#24272b): the shell: rail, primary buttons, tooltips and the drop veil. Raised (#2e3236) and active (#3a3f44) steps handle hover and the current nav item.

### Neutral
- **Powder Coat** (#e2e5e1): the work-area ground.
- **Panel** (#f6f7f4) and **Panel Sunk** (#eceee9): blocks, toolbars, segmented-control wells.
- **Line** (#cdd1cb) / **Line Strong** (#b9beb8): dividers and table rules; strong for header rules and input strokes.
- **Ink** (#17191b), **Ink 2** (#464c51), **Ink 3** (#5f666c): primary, secondary and tertiary text. Ink 3 is the floor for any text on panel or ground.
- **Tape White** (#fbfbf7) with **Tape Ink** (#141618): the label-maker tape.

### Cable jackets (categorical, fixed order)
TCP blue (#2a62c9), TLS teal (#00939e), HTTP orange (#d4691a), UDP green (#1f9457), DNS violet (#7b4bc4), ICMP red (#cf3a32), Other magenta (#b84fb0). Context jackets outside the categorical set: link-layer graphite (#3a3f45), IP steel (#8c949b), ARP slate (#5d6b7a), Data white (#e7e9e4, drawn with a 1px Line Strong inner stroke). This order was checked with a colour-vision-deficiency palette validator. Adjacent pairs are distinguishable to normal vision. Green and orange sit in the 6–8 ΔE band for protan vision, which is legal only because every use carries a tape label or legend.

### Named Rules
**The Signal Rule.** Signal Yellow (#f2d21b) marks the current selection: the selected packet row, the selected field, its bytes, its cable segment's tape, and its cell in the packet grid. Nothing else is ever yellow or near-yellow, and no series colour may sit in the yellow family.

**The Jacket Follows the Protocol Rule.** A protocol keeps its jacket colour everywhere: in cable runs, tape chips, charts, legends and hex tints. Filtering never repaints a survivor.

## Typography

**Display / Label Font:** Barlow Condensed (with Arial Narrow, system sans)
**Body Font:** Barlow (with system-ui)
**Data Font:** JetBrains Mono (with ui-monospace, Consolas)

**Character:** A condensed industrial grotesque, close to the faces printed on equipment plates and label tape, paired with its regular-width sibling for reading. Mono is reserved for bytes, addresses, offsets and measured numbers. All three are self-hosted from `fonts/`.

### Hierarchy
- **Display** (700, clamp(38px, 5vw, 56px), 1, uppercase): the intake heading only.
- **Headline** (700, 34px, 1, uppercase): view titles such as Overview.
- **Title** (600, 19–20px, 1.1): block and pane headings.
- **Body** (400, 14px, 1.45): prose, tree labels and info text. Lede 17px with a 60ch measure.
- **Label** (700, 11.5–12px, 0.07–0.08em, uppercase): tape, table headers, plate and fact labels.
- **Data** (400, 12–12.5px, mono, tabular numerals): bytes, addresses, numbers and the filter input.

### Named Rules
**The Mono Means Measured Rule.** Mono is set only on values a machine produced (bytes, addresses, offsets, counts, timestamps), never on prose or labels.

## Layout

The desktop app is a fixed 232px graphite rail plus a fluid work area. The Packets view stacks four rows: toolbar (auto), packet list (minmax(150px, 1fr)), cable-run band (auto) and detail (minmax(220px, 1.05fr)). Detail splits into a field tree and hex bytes side by side. Panes scroll internally, and the packet list is virtualised (28px rows).

- **At ≤1280px:** list columns tighten and the Layers column narrows to 72px.
- **At ≤1100px:** detail stacks vertically and the overview pair collapses to one column.
- **At ≤860px:** the rail becomes a top bar and the Packets view scrolls as one page. List rows become two lines (48px: protocol + info, then mono `src → dst`), and the mini cable becomes a 3px line along each row's bottom edge. A Fields/Bytes switch shows one detail pane at a time.

Spacing runs on 4/8/12/20/32, with block padding of 18–20px.

## Elevation & Depth

Mostly flat, built from tonal layering: rail, then ground, then panel, then white list surfaces. Shadows are reserved for things that really sit above the page:
- **Tape** (`0 1px 2px rgba(20,22,24,0.28), inset 0 0 0 0.5px rgba(20,22,24,0.12)`): laminated tape lifting off the surface it is stuck to.
- **Popover** (`0 10px 28px rgba(20,22,24,0.2), 0 1px 3px rgba(20,22,24,0.16)`): the syntax popover, with no border.
- **Tooltip** (`0 6px 18px rgba(20,22,24,0.28)`): chart tooltips on graphite.

## Shapes

Small radii: 2px tape, 4px panels and controls, 6px only at the free ends of a cable run (8px on the large protocol-mix cable). Segments between ends are square-cut and separated by 2–3px gaps, like joints. Blocks have a 1px Line border and no shadow.

## Components

### Cable run (signature)
- **Structure:** a flex row of segments. Each segment has `flex-grow` equal to its byte count, a minimum width of 78px (62px on mobile), and a 26px jacket bar with a tape label inset 8px. Below the bar sit the byte count (condensed 13px) and the byte range (mono 11px).
- **Selection:** the segment holding the current selection turns its tape signal yellow.
- **Hover:** cross-highlights the same byte range in the tree and the hex view.
- **Motion:** on packet change, segments reel in from the left (clip-path inset, 320ms ease-out, 28ms stagger), and only when reduced motion is not requested.

### Tape label and protocol tag
- **Tape:** white laminate, condensed 700 uppercase, 2px radius, tape shadow.
- **Protocol tag:** a 9×13px jacket stub butted against the tape. Use it wherever a protocol is named in a list or table.

### Buttons
- **Primary:** graphite, white text, 40px tall (46px on intake), 4px radius. Hover goes to the active graphite step; active nudges down 1px.
- **Secondary:** panel with a Line Strong stroke. Hover goes to white with an Ink 3 stroke.
- **Rail:** raised graphite with a #4a5056 stroke.

### Inputs
- **Filter:** white field with a Line Strong stroke and a sunk "FILTER" label cell, mono 13.5px text.
- **Focus:** TCP-blue stroke plus a 3px 16% halo.
- **Error:** danger stroke and halo, with the message in the toolbar.

### Navigation
Condensed 600 17px rail items. Mute by default. Hover uses raised graphite. The current item uses active graphite with white text, and a mono count sits right-aligned.

### Segmented control
A sunk well with white raised selection (`0 1px 2px` shadow). Used for Packets/Bytes, Chart/Table and Fields/Bytes.

### Packet list row
28px tall, mono numbers right-aligned, protocol tag, info truncated with an ellipsis, and a mini cable strip. Hover is #f1f3ef. When selected, the row is fully signal yellow.

## Do's and Don'ts

### Do:
- **Do** pair every jacket colour with a tape label, a legend or a table row.
- **Do** size layer segments by real byte counts. Extent made visible is the point.
- **Do** keep controls standard (buttons, inputs, segmented controls, sortable table headers) and let the world speak through type, palette and the cable.
- **Do** offer a table view beside every chart.

### Don't:
- **Don't** use yellow, mustard or amber for anything except the current selection.
- **Don't** add gradients, sheen or bevels to cables or panels. Jackets are flat colour.
- **Don't** dress the screen as a datacenter (rack screws, blinking LEDs, cage-nut stripes). The world lends type, palette and the cable run only.
- **Don't** set prose or labels in mono.
