# browsesieve Architecture (v0)

## 1. Core Design Principle: Two Chokepoints, One Binary

A single CDP WebSocket proxy calling `Fetch.enable` fails in production for two reasons:
1. **Playwright `Fetch.enable` collision:** Chromium allows only one active `Fetch` handler per target session. Playwright uses `Fetch.enable` internally for `page.route()` and `--allowed-origins`.
2. **DNS-rebinding SSRF & pre-existing Service Workers:** `Fetch.enable` inspects URL hostname strings before DNS resolution (missing `127.0.0.1.nip.io` or 0-TTL rebinding) and misses pre-existing Service Workers on authenticated sessions.

`browsesieve` solves both by running **two local listeners inside one static Rust binary**:

| Component | Port (Default) | Enforces | Why Here |
|---|---|---|---|
| **CDP WebSocket Proxy** | `ws://127.0.0.1:9222` | Cross-tab taint state (`~2 KB/session`), CDP escape-method gating (`Runtime.evaluate`, cookies, file inputs), `AXTree` Unicode/hidden-DOM hygiene (`DOMSnapshot`). | Sees tabs, origins, AXTree snapshots, and CDP method calls without touching `Fetch.enable`. |
| **HTTP/CONNECT Egress Proxy** | `http://127.0.0.1:8888` (via Chromium `--proxy-server`) | Post-DNS TCP-connect IP/CIDR SSRF blocks, strict RFC URL parsing, redirect-safe `allowed_origins`, and secret/canary leak checks (plain, Base64, URL-encoded, hex, reversed). | Intercepts every TCP socket (main frames, 30x redirects, XHR, WebSockets, OOPIFs, pre-existing Service Workers) after DNS lookup. |

---

## 2. Compact Cross-Tab Taint Model (`~2 KB/session`)

Each Chromium browser context tracks five small fields in memory (`<0.2 ms` evaluation):

1. **Origin Trust Registry:** Classifies each eTLD+1 as `TrustedSensitive` (Gmail, GitHub, Jira, Slack, Banking, IdPs), `LocalInternal` (`localhost`, RFC 1918, `169.254.169.254`, `file://`), `TrustedPublic`, or `UntrustedExternal`.
2. **Session Taint Bitmask + Provenance Ring:** `taint_flags: u32` plus the last 16 tainting origins. Reading DOM/AXTree from `UntrustedExternal` or a UGC path on a trusted site (e.g., `github.com/*/issues/*`) sets `TAINTED_READ = true`.
3. **Read-vs-Write Separation:** Subresource `GET` loads to CDN/OAuth origins remain permitted to avoid breaking SPAs; state-changing verbs (`POST`, `PUT`, `DELETE`) and sensitive-origin switches require untainted state, explicit policy allow, or human approval.
4. **Secret & Canary Matcher (`~512 B`):** Tracks session-minted canaries and sensitive token patterns observed on `TrustedSensitive` tabs across raw, Base64, URL-encoded, hex, and reversed encodings.
5. **Audit Event Stream:** Emits structured JSONL records for every blocked redirect, SSRF attempt, tainted transition, secret leak, or stripped hidden node.

---

## 3. Target Policy Format (`browsesieve.yaml`)

```yaml
version: 1

ssrf:
  block_private_ips: true        # 127.0.0.0/8, ::1, RFC 1918, 169.254.0.0/16
  block_file_scheme: true
  allow_hosts: []

origins:
  trusted_sensitive:
    - "mail.google.com"
    - "github.com"
    - "*.atlassian.net"
  allowed_egress: []             # empty = allow normal public reads, gate tainted writes
  oauth_exempt_redirects:
    - "accounts.google.com"
    - "id.atlassian.com"
    - "login.microsoftonline.com"

taint:
  on_tainted_cross_origin_write: deny    # deny | prompt | webhook
  on_tainted_sensitive_nav: prompt
  max_tainted_query_bytes: 512

cdp_gates:
  block_methods:
    - "Network.getAllCookies"
    - "Storage.getCookies"
    - "DOM.setFileInputFiles"
  runtime_evaluate: audit                # allow | audit | deny

dom_hygiene:
  strip_unicode_control: true            # tag block, bidi overrides, zero-width
  hidden_css_mode: audit                 # audit | strip
  min_hidden_prose_chars: 120
```

---

## 4. Honest Security Boundaries

- **What `browsesieve` guarantees deterministically:** No redirect-based origin escape, no DNS-rebinding or `localhost`/metadata SSRF, no unauthorized cross-tab secret exfiltration via encoded URLs/POSTs, and no silent `opacity: 0` / Unicode-tag stealth payloads.
- **What `browsesieve` does NOT guarantee alone:** Detecting a visible natural-language social-engineering attack that stays inside a single already-authorized read-only action. Teams needing semantic visible-text scoring can connect an optional webhook to `StackOneHQ/defender`, `BrowseSafe-Guard`, or `Northstar 4B`.
