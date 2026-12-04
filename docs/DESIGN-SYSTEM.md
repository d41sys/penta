# Penta Visual Design System

**Aesthetic:** Minimalist editorial schematic style — strictly **Blue, Gray, and White** only. Zero gradients, zero drop shadows, zero rainbow color-coding.

---

## 1. Color Palette (WCAG AA Verified)

Every text and icon token clears a minimum **4.5:1** contrast ratio against `paper` (`#f8fafc`).

| Semantic Role | Hex / Value | Family | Usage |
|---|---|---|---|
| `paper` | `#f8fafc` | White | Page & diagram canvas background |
| `paper-2` | `#f1f5f9` | Light Gray | Secondary container / subtle alternating band |
| `surface` | `#ffffff` | Pure White | Standard node fill, summary cards |
| `ink` | `#1e293b` | Deep Gray | Primary text, primary node strokes, H1 title |
| `muted` | `#475569` | Medium Gray | Secondary text, default arrows, sublabels |
| `soft` | `#526071` | Cool Gray | Zone eyebrows, boundary labels, metadata |
| `rule` | `rgba(30, 41, 59, 0.12)` | Hairline Gray | Dividers, card borders, subtle layer separators |
| `rule-solid` | `#cbd5e1` | Light Gray | Baselines, dashed containers, inactive borders |
| `accent` | `#1d4ed8` | Architectural Blue | **Focal highlight (max 1–2 elements per diagram)** |
| `accent-tint` | `rgba(29, 78, 216, 0.06)` | Whisper Blue | Fill for focal nodes / highlighted layer |
| `link` | `#2563eb` | Cobalt Blue | Network, HTTP/Proxy, and external API flows |

### Rules
- **Strict 3-family discipline:** Only Blue, Gray, and White appear in figures and UI chrome. No coral, orange, purple, green, or neon glows.
- **Focal restraint:** Reserve `accent` (`#1d4ed8`) for at most **1–2 focal elements** per figure so the reader's eye lands immediately on the core claim.
- **Borders over shadows:** Never apply `box-shadow` or SVG drop filters. Use 1px hairline borders and subtle paper/white surface contrast.

---

## 2. Typography

| Role | Font Family | Size | Weight | Usage |
|---|---|---|---|---|
| `title` | Instrument Serif | `1.75rem` | `400` | Figure page heading |
| `node-name` | Geist (sans) | `12px` | `600` | Component and actor names |
| `sublabel` | Geist Mono | `9px` | `400` | Protocols, ports, technical specs |
| `eyebrow` | Geist Mono | `7–8px` | `500` (uppercase, tracked) | Type tags, zone labels, legend header |
| `arrow-label` | Geist Mono | `8px` | `400` (uppercase, tracked) | Connector labels on opaque paper masks |
| `callout` | Instrument Serif *italic* | `14px` | `400` | Editorial annotations (max 2 per figure) |

---

## 3. Diagram Craft Rules

All diagrams under `docs/diagrams/` are self-contained HTML files with inline SVG following:
1. **4px structural grid** for all node coordinates, dimensions, and spacing.
2. **Complexity budget:** ≤ 9 nodes, ≤ 12 arrows, ≤ 2 focal blue elements per figure.
3. **Orthogonal connectors only** (`r=8` rounded elbows; zero diagonal lines; ≥ 6px gap between label masks and strokes; fanned attach points ≥ 12px apart).
4. **Accessible SVG contract:** `role="img"`, prefixed `<title>` and `<desc>` IDs, responsive horizontal scroll container with print media fallback.
5. **Automated verification:** Every figure passes `verify_geometry.py` and `self_check.py`.
