# browsesieve Architecture (v0)

## 1. Core Design Principle: Two Chokepoints, One Binary

A single CDP WebSocket proxy calling `Fetch.enable` fails in production for two reasons:
1. **Playwright `Fetch.enable` collision:** Chromium allows only one active `Fetch` handler per target session. Playwright uses `Fetch.enable` internally for `page.route()` and `--allowed-origins`.
2. **DNS-rebinding SSRF & pre-existing Service Workers:** `Fetch.enable` inspects URL hostname strings before DNS resolution (missing `127.0.0.1.nip.io` or 0-TTL rebinding) and misses pre-existing Service Workers on authenticated sessions.

`browsesieve` solves both by running **two local listeners inside one `#![forbid(unsafe_code)]` static Rust binary (`<20 MB`)**:

| Component | Port (Default) | Enforces | Why Here |
|---|---|---|---|
| **CDP WebSocket + `/json/*` Proxy** | `http://127.0.0.1:9222` & `ws://127.0.0.1:9222` | Rewrites `GET /json/version`, `/json/list`, and `/json` `webSocketDebuggerUrl` to the proxy address (so `connectOverCDP('http://...')` cannot bypass gating); gates CDP escape methods (`Network.getAllCookies`, `Storage.getCookies`, `DOM.setFileInputFiles`, `Browser.setDownloadBehavior`), policy-controlled script methods, and nested `Target.sendMessageToTarget` payloads; preserves flattened `Target` `sessionId` multiplexing and M2 taint/AXTree seams without ever calling `Fetch.enable`. | Sees tabs, OOPIFs, workers, AXTree snapshots, and CDP commands while remaining 100% compatible with Playwright `page.route()`. |
| **HTTP/CONNECT Egress Proxy** | `http://127.0.0.1:8888` (via Chromium `--proxy-server` + `--proxy-bypass-list=<-loopback>`) | Strict RFC 3986 URL & `CONNECT` authority pre-validation (closing `user:pass@host`, `file://`, non-HTTP(S), backslashes, `Host`-vs-URI mismatch, decimal/octal/hex/short IPv4); single-lookup post-DNS 22-CIDR + unconditional self-port SSRF blocking with `SocketAddr`-pinned TCP dialing; `allowed_origins` and pair-scoped OAuth enforcement across initial requests, XHR, WebSocket `101` upgrades, `301/302/303/307/308` `Location`, WHATWG `Refresh`, and `CONNECT` `host:port`. | Intercepts every TCP socket (main frames, redirects, XHR, WebSockets, OOPIFs, pre-existing Service Workers) after a single DNS resolution before `TcpStream::connect`. |

---

## 2. Compact Cross-Tab Taint Model (`~2 KB/session`, Milestone 2)

Each Chromium browser context tracks five small fields in memory (`<0.2 ms` evaluation) wired through the narrow synchronous `EgressHook` and `CdpHook` seams defined in Milestone 1:

1. **Origin Trust Registry:** Classifies each eTLD+1 as `TrustedSensitive` (Gmail, GitHub, Jira, Slack, Banking, IdPs), `LocalInternal` (`localhost`, RFC 1918, `169.254.169.254`, `file://`), `TrustedPublic`, or `UntrustedExternal`.
2. **Session Taint Bitmask + Provenance Ring:** `taint_flags: u32` plus the last 16 tainting origins (fail-closed capacity latch with zero FIFO eviction). Reading DOM/AXTree from `UntrustedExternal` or a UGC path on a trusted site (e.g., `github.com/*/issues/*`) sets `TAINTED_READ = true`.
3. **Read-vs-Write Separation:** Subresource `GET` loads to CDN/OAuth origins remain permitted to avoid breaking SPAs; state-changing verbs (`POST`, `PUT`, `DELETE`) and sensitive-origin switches require untainted state, explicit policy allow, or human approval.
4. **Secret & Canary Matcher (`~512 B`):** Tracks session-minted canaries and sensitive token patterns observed on `TrustedSensitive` tabs across raw, Base64 (all 3 byte-alignment shifts + base64url), tolerant percent-encoding, hex, and reversed encodings.
5. **Audit Event Stream:** Emits structured JSONL records via `tracing` for every allowed, audited, or blocked request, redirect, SSRF attempt, CDP command, or M2 taint/hygiene event.

---

## 3. Target Policy Format (`browsesieve.yaml`, v1)

Every section uses strict fail-closed validation (`#[serde(deny_unknown_fields)]`, `version == 1`). Loopback entries in `ssrf.allow_hosts` MUST pin an explicit numeric port (`1..=65535`); proxy self-ports (`egress_listen` / `cdp_listen`) are unconditionally denied even if allowlisted.

```yaml
version: 1

ssrf:
  block_private_ips: true        # 22 CIDRs: 0/8, 10/8, 100.64/10, 127/8, 169.254/16, 172.16/12, 192.168/16, 224/4, 240/4, ::/96, 64:ff9b::/96, fe80::/10, fc00::/7, ff00::/8, ::ffff:*
  block_file_scheme: true
  allow_hosts: []                # e.g. ["127.0.0.1:4321"] — portless loopback entries are rejected fail-closed

origins:
  trusted_sensitive:
    - "mail.google.com"
    - "github.com"
    - "*.atlassian.net"
  allowed_origins: []            # YAML alias `allowed_egress` accepted; empty = allow public reads, gate tainted writes
  oauth_exempt_redirects:
    - "accounts.google.com"
    - "id.atlassian.com"
    - "login.microsoftonline.com"
  oauth_redirect_pairs:          # M0-hardened bidirectional [rp_host, idp_host] pairs
    - ["jira-app.test", "id-sso.test"]

taint:
  on_tainted_cross_origin_write: deny    # deny | prompt | webhook
  on_tainted_sensitive_nav: prompt
  max_tainted_query_bytes: 512           # 1..=65536

cdp_gates:
  block_methods:
    - "Network.getAllCookies"
    - "Storage.getCookies"
    - "DOM.setFileInputFiles"
    - "Browser.setDownloadBehavior"
  runtime_evaluate: audit                # allow | audit | deny (default: audit)
  runtime_call_function_on: audit        # allow | audit | deny (default: audit)
  add_script_on_new_document: audit      # allow | audit | deny (default: audit)

dom_hygiene:
  strip_unicode_control: true            # tag block, bidi overrides, zero-width
  hidden_css_mode: audit                 # audit | strip
  min_hidden_prose_chars: 120            # 1..=100000
```

---

## 4. Honest Security Boundaries

- **Plain-HTTP Layer-7 vs HTTPS `CONNECT` Layer-4 Gating (DD-03):** `browsesieve` v0 does **not** generate a local TLS MITM CA or decrypt HTTPS payloads inside `CONNECT` tunnels.
  - On **plain HTTP**, the egress proxy enforces full Layer-7 inspection across initial URLs, `Host` headers, XHR, WebSocket `101` upgrades, `301/302/303/307/308` `Location` redirects, and WHATWG `Refresh` headers.
  - On **HTTPS `CONNECT`**, the egress proxy enforces strict Layer-4 authority syntax, `userinfo` rejection, `Host`-vs-authority validation, `allowed_origins` `host:port` gating, and single-lookup post-DNS 22-CIDR + self-port SSRF blocking before `TcpStream::connect`. Encrypted L7 redirects or bodies inside TLS tunnels are not decrypted by the egress proxy (correlating CDP `Network` metadata in Milestone 2 extends visibility without calling `Fetch.enable`).
- **What `browsesieve` guarantees deterministically:** No redirect-based origin escape on HTTP, no DNS-rebinding or `localhost`/metadata/self-port SSRF on HTTP or `CONNECT`, no bypass of CDP method gating via `/json/*` discovery or `Target.sendMessageToTarget` nesting, and zero `Fetch.enable` collision with Playwright.
- **Playwright `connectOverCDP` & `Browser.setDownloadBehavior` note:** Default policy blocks `Browser.setDownloadBehavior` fail-closed. Because Playwright's `chromium.connectOverCDP()` automatically sends `Browser.setDownloadBehavior` during default-context bootstrap, Playwright deployments that require `connectOverCDP()` can configure `cdp_gates.block_methods` to the 3 non-bootstrap escape methods (`Network.getAllCookies`, `Storage.getCookies`, `DOM.setFileInputFiles`) until parameter-scoped download-behavior gating (`behavior: "deny"` only) lands in Milestone 2.
- **What `browsesieve` does NOT guarantee alone:** Detecting a visible natural-language social-engineering attack that stays inside a single already-authorized read-only action. Teams needing semantic visible-text scoring can connect an optional webhook to `StackOneHQ/defender`, `BrowseSafe-Guard`, or `Northstar 4B` in Milestone 3.
