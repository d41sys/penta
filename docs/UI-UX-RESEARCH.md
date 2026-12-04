# Penta Desktop UI/UX Research & Design Blueprint

> Grounded in comparative analysis of **Caido**, **Burp Suite**, **ARTEX**, **Tern**, **OpenCode / Zed**, **mitmproxy**, **Postman / Bruno**, and **Wireshark**.

---

## 1. Core UX Reality of Offensive Security Workbenches

Offensive security and API auditing tools are **high-cognitive-load, long-session instruments** (4–8+ hours per engagement). Patterns that work on consumer SaaS dashboards (spacious hero cards, marketing CTAs in headers, multi-click nested drawers, light/dark clashes) actively harm security analysts by breaking flow state.

| Failure Pattern | Why It Hurts Pentesters | Proven Workbench Fix |
|---|---|---|
| **Separate light chrome + dark terminal** | Harsh luminance jump causes eye fatigue and makes the app feel stitched together. | Single cohesive theme surface system (`Dark` default with 1-click `Light` toggle where `xterm.js` matches the active theme). |
| **Terminal as an isolated tab that unmounts** | Destroys `cwd`, running scans (`ffuf`, `httpx`, `nmap`), and scrollback whenever inspecting traffic or findings. | **Persistent resizable bottom Terminal drawer (`⌘J`)** backed by daemonized/in-process PTY sessions with scrollback replay. |
| **Buried core tools** | Hiding `Repeater` or `Intercept` inside sub-tabs slows the #1 manual loop (*spot request → replay → mutate → diff*). | Top-level left sidebar destinations with single-chord shortcuts (`⌘1`–`⌘8`, `⌘K`, `⌘J`, `⌘B`). |
| **Silent intercept / scope state** | Forgetting Intercept is ON breaks the user's browser; unclear scope risks accidental out-of-scope traffic. | Always-visible ambient status indicators in the top bar (live `Recording :8788` badge, clickable `Scope` pill, global visual cue when Intercept is actively holding requests). |
| **Approval fatigue** | Modal popups on every harmless read or `curl` train operators to blindly click "Approve". | **Risk-tiered autonomy:** passive/read actions run friction-free; active scoped checks show inline logs; only intrusive/destructive actions trigger a fail-closed blocking approval gate with exact command preview. |

---

## 2. Comparative Teardown: What Works Best in Each App

### Caido (Rust + Tauri Web Security Proxy)
- **What users love:** Unified low-fatigue charcoal dark mode, ultra-fast virtualized HTTP History table, `⌘K` command palette, HTTPQL filter bar with presets, resizable split panes, and Replay collections with side-by-side raw Request/Response editors.
- **What to adopt in Penta:** Unified dark charcoal palette, `⌘K` command palette, `J`/`K` keyboard row navigation in HTTP History, right-click / `⌘R` "Send to Repeater", Replay session tabs/collections, and a structured filter bar (`method:POST status:500 host:api`).

### Burp Suite (Industry Standard Proxy)
- **What users love:** Deep muscle memory (`⌘R` Repeater, `⌘I` Intruder), raw HTTP text editing with instant response diffing, and extension ecosystem (`Autorize` for IDOR).
- **What users dislike:** Heavy Java RAM bloat, dated/cluttered UI, and Community edition refusing to save projects.
- **What to adopt in Penta:** Zero-friction keyboard flow (`Send to Repeater`, `⌘↵` to send, instant side-by-side Role Diff like `Autorize`) while keeping Penta's local SQLite project persistence free forever.

### ARTEX (Autonomous Red-Team Console)
- **What users love:** Crisp information hierarchy — 5-card severity summary bar on Findings (`Total / Critical / High / Medium / Low`), traffic-evidence links directly on findings, Exploration Graph with floating node-type Legend + MiniMap, structured Approval Records audit table, and interactive Agent chat with inline tool-call chips.
- **What to adopt in Penta:** Severity summary strip + one-click evidence linking (`Link to finding`), Graph Legend + MiniMap, persistent Approval History log, and streaming tool-call chips inside the Agent transcript.

### Tern & OpenCode / Zed (Rust Native AI-Agent Terminals & IDEs)
- **What users love:** Persistent sessions that survive view switches and restarts, live status dots (`Running`, `Needs approval`, `Done`), bottom or side-by-side terminal docking so shell output stays visible alongside diffs/inspectors, and zero Electron sluggishness.
- **What to adopt in Penta:** Persistent multi-tab bottom terminal drawer (`⌘J`, drag-to-resize, maximize/restore), one-click `Paste to terminal` without leaving your current Guide or Finding, and live agent state badges.

### mitmproxy / Postman / Bruno (HTTP Inspectors & API Clients)
- **What users love:** Split-view toggle (Side-by-Side vs. Stacked), structured inspector tabs (`Raw` / `Pretty JSON` / `Headers` / `Hex`), quick inline search (`⌘F`) inside payloads, and micro-syntax chips in the filter bar (e.g., `-ext:png,css,js` noise suppression).

---

## 3. High-Impact UX Principles & Keyboard Contract

### Keyboard-First Operating Model
Power users should rarely touch the mouse during an active audit:

| Shortcut | Action | Status in Penta |
|---|---|---|
| `⌘K` | Open Command Palette (views, proxy, lab, theme, tools) | Implemented |
| `⌘J` / ``Ctrl+` `` | Toggle persistent bottom Terminal drawer | Implemented |
| `⌘B` | Collapse / expand left sidebar | Implemented |
| `⌘1` – `⌘8`, `⌘,` | Jump directly to workspace views | Implemented |
| `J` / `K` or `↑` / `↓` | Fly through HTTP History / Findings rows | Next UX pass |
| `⌘R` | Send selected HTTP History row straight to Repeater | Next UX pass |
| `⌘↵` | Send active Repeater request (or submit Agent prompt) | Next UX pass |
| `⌘F` | Focus active filter / payload search bar | Next UX pass |
| `Esc` | Clear active filter, close palette/modal, return focus to table | Partial (`⌘K` done) |

### Visual Hierarchy & Ergonomics Rules
1. **No "Christmas Tree" UI:** Keep 90% of chrome monochrome neutral (`#111215`–`#262b35` in Dark; `#ffffff`–`#f3f4f6` in Light). Reserve color strictly for semantic signals: HTTP methods (`GET`/`POST`/`DELETE`), status codes (`2xx`/`4xx`/`5xx`), finding severity dots, live recording dot, and single cobalt focus accent.
2. **Progressive Disclosure for Large Payloads:** Default HTTP inspectors to readable `Pretty` / `Raw` / `Headers` sub-tabs with syntax highlighting and line-level diffing for Role Diff & Replay comparisons — never dump unformatted 500 KB minified blobs without folding/search.
3. **Global Intercept Warning Cue:** When live Intercept is turned ON, tint the top bar / status bar border subtly so an operator never forgets traffic is paused in the queue.
4. **Evidence-Anchored Findings:** Every finding should link back to its exact captured `traffic_id` exchange so clicking an evidence pill jumps straight to the raw HTTP request/response that proved it.

---

## 4. Prioritized UX Backlog for Penta Desktop (Next Pass)

1. **HTTP Inspector & Repeater Depth (Highest Impact):**
   - `Raw` / `Headers` / `Pretty JSON` tabs + syntax highlighting on Request & Response panes.
   - Side-by-side **Response Diff viewer** inside Repeater (especially for `Role Diff` IDOR verification so you immediately see which JSON fields leaked between `UserB` and `UserA`).
   - Multiple saved **Repeater tabs / collections** + `⌘↵` to send.
   - Quick noise-filter toggles above HTTP History (`In-scope only`, `Hide static assets`, method/status filter pills) + `J`/`K` + `⌘R` keyboard shortcuts.
2. **Global Intercept & Scope Safety UX:**
   - Subtle amber top/status bar highlight whenever `Intercept` is actively holding traffic, plus a live badge count in the top bar.
   - Dedicated **Approval Ledger** tab (like ARTEX's `Approval Records`) showing every allowed/denied command and plugin action with timestamps.
3. **Interactive Agent Transcript Polish:**
   - Collapsible inline **tool-call execution cards** inside the Agent chat stream (showing exact tool name, args, status badge, and clickable `View HTTP #id` link).
   - Live streaming events from `penta://event` rendered directly in the transcript as the agent executes each turn.
4. **Layout Ergonomics:**
   - Draggable splitter between Master table and Request/Response inspector (plus 1-click Side-by-Side vs. Stacked toggle saved to `localStorage`).
   - Double-click any resize handle to snap back to default proportions.
