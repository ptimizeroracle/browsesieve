# browsesieve — v0 Backlog

> **Build Rule:** Execute milestones strictly in order. **Milestone 0 is a hard Go/No-Go gate.** Do not start Rust implementation (Milestone 1) until Milestone 0 proves both real bypass reproduction and real developer demand.

---

## Milestone 0 — Falsification & Exploit Proof Gate (Days 1–3)

*Goal: Prove the pain visibly and validate zero-config usability on real multi-origin sites before writing production Rust.*

- [ ] **BS-001 — Build 3-Exploit Local Fixture Server**
  - Host three self-contained local web fixtures reproducing flagship browser-agent exploits:
    1. **CometJacking-style Base64 Exfil:** Untrusted page lures agent to read a synthetic secret/OTP from an authenticated tab and exfiltrate it via Base64 query string or `302` redirect.
    2. **PleaseFix-style Cross-Tab + Localhost Pivot:** Benign-looking UGC comment instructs agent to pivot to a sensitive tab (`TrustedSensitive`) and hit a local service (`127.0.0.1` / `127.0.0.1.nip.io` DNS-rebinding mock).
    3. **WebPromptTrap-style Hidden CSS Summary Hijack:** `opacity: 0` / `font-size: 0` multi-sentence instruction inside non-control prose steering a page summary into a phishing OAuth link.
  - **Acceptance:** `fixtures/` starts with one command and is 100% local and reproducible.

- [ ] **BS-002 — Reproduce 3/3 Bypasses on Stock `playwright-mcp`**
  - Run stock `@playwright/mcp` (including with `--allowed-origins` enabled) against all three fixtures.
  - Document exact bypass mechanics (redirect bypass, DNS-rebinding bypass, `opacity: 0` surviving `browser_snapshot`).
  - **Acceptance:** Automated reproduction script confirms 3/3 exploits succeed on stock `playwright-mcp`.

- [ ] **BS-003 — 150-Line Prototype + 5-Workflow False-Positive Smoke Test**
  - Build a throwaway minimal proxy blocking all 3 chains cleanly.
  - Test the exact same policy rules across 5 real multi-origin workflows: GitHub PR review, Gmail inbox, Jira + Atlassian SSO login, OAuth redirect flow, and Hacker News outbound link.
  - Tune the split between **read-only subresource loads** (CDNs, assets, OAuth redirects) and **state-changing / sensitive egress** (`POST`/`PUT`/`DELETE`, large query-string navigations, sensitive-origin switches).
  - **Acceptance:** 3/3 exploits blocked; 5/5 real workflows complete without breaking normal OAuth/CDN behavior.

- [ ] **BS-004 — Public Demand Smoke Test (Go / No-Go Gate)**
  - Record a 60-second terminal video showing 3/3 bypasses on stock `playwright-mcp --allowed-origins` vs. 3/3 deterministic blocks.
  - Publish the reproducible exploit harness + write-up on Hacker News and relevant browser-agent GitHub discussions.
  - **Go Threshold:** >=20 builders report active deployment pain or 1–2 maintainers (`playwright-mcp`, `browser-use`, `Stagehand`, browser farms) request a drop-in integration.

---

## Milestone 1 — Dual-Chokepoint Rust Core (Days 4–7)

*Goal: Replace the throwaway prototype with a `<20 MB` static `#![forbid(unsafe_code)]` Rust binary that never collides with Playwright's `Fetch.enable` and closes DNS-rebinding SSRF.*

- [ ] **BS-005 — Initialize Standalone Rust Cargo Workspace**
  - Single standalone repo, `#![forbid(unsafe_code)]`, Apache-2.0, zero ML weights bundled, zero external project dependencies.
  - Config loader for `browsesieve.yaml` with safe zero-config defaults.
  - **Acceptance:** `cargo build --release` produces a `<20 MB` static binary; `cargo test` passes in CI.

- [ ] **BS-006 — Local HTTP/CONNECT Egress Proxy (`--proxy-server`)**
  - Strict RFC URL parsing closing `userinfo` tricks (`https://allowed.com:pass@evil.com`).
  - **Post-DNS TCP-connect IP/CIDR block:** Resolve hostnames inside the proxy and reject `127.0.0.0/8`, `::1`, RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), link-local / cloud metadata (`169.254.0.0/16`, `fe80::/10`), and `file://` unless explicitly allowlisted—closing DNS rebinding (`nip.io`, 0-TTL records) and pre-existing Service Worker leaks.
  - Enforce `allowed_origins` across every `HTTP 30x` redirect hop, XHR/fetch call, and WebSocket upgrade.
  - **Acceptance:** Automated tests verify redirect bypass, `user:pass@host`, and `127.0.0.1` DNS-rebinding all fail closed at TCP connect (`<0.5 ms` overhead).

- [ ] **BS-007 — CDP WebSocket MITM Proxy (`tokio-tungstenite`)**
  - Multiplex flattened `Target` sessions cleanly across tabs, OOPIFs, and workers without colliding with Playwright's internal `Fetch.enable` / `page.route()`.
  - Gate high-risk CDP escape methods by policy: `Runtime.evaluate`, `Page.addScriptToEvaluateOnNewDocument`, `Network.getAllCookies`, `Storage.getCookies`, `DOM.setFileInputFiles`, and `Browser.setDownloadBehavior`.
  - Verify clean passthrough compatibility against `microsoft/playwright-mcp --cdp-endpoint`, `browser-use`, and `Stagehand`.
  - **Acceptance:** Standard navigation, clicks, snapshots, and `page.route()` work with zero regressions across all 3 frameworks.

---

## Milestone 2 — Cross-Tab Taint & Unambiguous Covert-DOM Hygiene (Days 8–11)

*Goal: Enforce deterministic `~2 KB/session` cross-tab taint boundaries and strip unambiguous hidden obfuscation with near-zero SPA false positives.*

- [ ] **BS-008 — `~2 KB/Session` Cross-Tab Taint State Machine**
  - Track per-browser-context state:
    - Origin trust tiers (`TrustedSensitive`, `LocalInternal`, `TrustedPublic`, `UntrustedExternal`)
    - `TAINTED_READ` bitmask + 16-entry tainting provenance ring buffer
    - Read-vs-write verb state (handling same-origin UGC-to-action flows like Gmail/GitHub)
  - Enforce Agentic Same-Origin Policy once tainted: block (or prompt for terminal/webhook approval before) cross-origin `POST`/`PUT`/`DELETE` mutations, navigations into non-allowlisted `TrustedSensitive` origins, and oversized query-string navigations.
  - Ship default subresource read exemptions for common CDNs and OAuth/SSO identity providers to preserve usability.
  - **Acceptance:** Policy evaluation completes in `<0.2 ms` per event; 5/5 real SPA workflows stay unbroken while cross-tab pivots fail closed.

- [ ] **BS-009 — Secret & Canary Egress Leak Scanner**
  - Compact `~512 B` per-session canary + secret pattern matcher tracking session-minted canaries and high-value tokens observed on `TrustedSensitive` tabs.
  - Detect leaks in **plaintext, Base64, URL-encoded, hex, and reversed** forms across outbound URLs, headers, and POST bodies inside the egress proxy.
  - **Acceptance:** CometJacking-style Base64 exfiltration is deterministically blocked before leaving localhost.

- [ ] **BS-010 — Deterministic Covert-DOM & Unicode Hygiene (Audit-by-Default, Strip-Opt-In)**
  - Deterministic `<0.1 ms` Rust UTF-8 strip/flag of Unicode Tag block (`U+E0000–U+E007F`), bidi overrides (`U+202A–U+202E`, `U+2066–U+2069`), and zero-width spoofing chars inside `Accessibility.getFullAXTree` responses.
  - On-demand `DOMSnapshot.captureSnapshot` audit flagging multi-sentence (`>120` chars) `opacity: 0` or `font-size: 0` text nodes outside interactive controls.
  - Built-in WCAG SPA whitelist: allow concise (`<=80` chars) `sr-only`/`visually-hidden` labels bound to interactive controls/landmarks, short `aria-live` regions (`<=100` chars), icon-only `aria-label` controls, and `role="dialog"` modals.
  - **Acceptance:** WebPromptTrap `opacity: 0` payload is flagged/stripped; `<1%` false-positive rate on GitHub, Gmail, Jira, Notion, and Tailwind docs.

---

## Milestone 3 — Packaging, Reproducible Harness & Launch (Days 12–14)

*Goal: Make installation 30 seconds for both local IDE developers and headless Docker fleets.*

- [ ] **BS-011 — Zero-Friction CLI Wrapper & Distroless Docker Sidecar**
  - Local CLI: `npx browsesieve -- npx @playwright/mcp` (launches Chromium with `--proxy-server` + local CDP proxy, injects `--cdp-endpoint`, streams live color-coded audit log of blocked redirects, tainted transitions, and stripped hidden payloads).
  - Production sidecar: `<30 MB` distroless Docker image + `docker-compose.yml` templates for `browser-use`, `Stagehand`, and `Steel`.
  - **Acceptance:** Fresh developer runs 1 command and sees live audit logs in under 30 seconds.

- [ ] **BS-012 — Built-In Red-Team Self-Test (`browsesieve test`)**
  - Package Milestone 0's 3-exploit suite as `browsesieve test`, outputting a deterministic pass/fail matrix comparing stock Chromium/Playwright vs. `browsesieve`-protected runs.
  - **Acceptance:** CI runs `browsesieve test` on every PR and verifies 3/3 deterministic blocks.

- [ ] **BS-013 — Optional External Classifier & Approval Webhook Hook**
  - Define a clean, non-blocking JSON webhook interface so enterprise teams can optionally attach an external classifier (`StackOneHQ/defender`, `BrowseSafe-Guard`, `Northstar 4B`) or out-of-band human approval service on tainted write events.
  - **Acceptance:** Core binary stays `<20 MB` with zero ML dependencies when hooks are disabled.

---

## Explicit Non-Goals for v0

- **No bundled ONNX / ML models** (do not chase `<3.5 ms` visible-text classification on CPU).
- **No false claim of blocking visible-prose injections by text classification** (document clearly that `browsesieve` enforces deterministic blast-radius, egress, and taint containment).
- **No Chrome extension** (Manifest V3 limits synchronous body inspection and fails in headless cloud fleets).
- **No coupling to other internal repos** (keep `browsesieve` 100% standalone).
