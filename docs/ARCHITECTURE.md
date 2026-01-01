# browsesieve Architecture (v0)

## 1. Core Design Principle: Two Chokepoints, One Binary

A single CDP WebSocket proxy calling `Fetch.enable` fails in production for two reasons:
1. **Playwright `Fetch.enable` collision:** Chromium allows only one active `Fetch` handler per target session. Playwright uses `Fetch.enable` internally for `page.route()` and `--allowed-origins`.
2. **DNS-rebinding SSRF & pre-existing Service Workers:** `Fetch.enable` inspects URL hostname strings before DNS resolution (missing `127.0.0.1.nip.io` or 0-TTL rebinding) and misses pre-existing Service Workers on authenticated sessions.

`browsesieve` solves both by running **two local listeners inside one `#![forbid(unsafe_code)]` static Rust binary (`<20 MB`)** wired to one shared `Arc<SessionFirewall>`:

| Component | Port (Default) | Enforces | Why Here |
|---|---|---|---|
| **CDP WebSocket + `/json/*` Proxy** (`src/cdp_proxy.rs`) | `http://127.0.0.1:9222` & `ws://127.0.0.1:9222` | Rewrites `GET /json/version`, `/json/list`, and `/json` `webSocketDebuggerUrl` using `--cdp-public-host` or strictly validated `Host` headers on `0.0.0.0`/`[::]` binds (sending `Host: localhost:<port>` to non-IP upstreams); gates CDP escape methods (`Network.getAllCookies`, `Storage.getCookies`, `DOM.setFileInputFiles`, `Browser.setDownloadBehavior`), policy-controlled script methods, and nested `Target.sendMessageToTarget` payloads; assigns monotonic `conn_id` for passive `(conn_id, session_id, id)` AXTree / DOMSnapshot correlation and taint gating with **zero** `Fetch.enable` or synthetic CDP RPC injection. | Sees tabs, OOPIFs, workers, AXTree/DOMSnapshot replies, and CDP commands while remaining 100% compatible with Playwright `page.route()` and Docker sidecar networking. |
| **HTTP/CONNECT Egress Proxy** (`src/egress_proxy.rs`) | `http://127.0.0.1:8888` (via Chromium `--proxy-server` + `--proxy-bypass-list=<-loopback>`) | Strict RFC 3986 URL & `CONNECT` authority pre-validation; single-lookup post-DNS 22-CIDR + unconditional self-port (including loopback upstream CDP) SSRF blocking with `SocketAddr`-pinned TCP dialing (with all `--resolve` overrides still routed through unmodified `validate_resolved_addrs`); `allowed_origins` and pair-scoped OAuth enforcement; pre-connect bounded `4 MiB` body collection on non-WebSocket HTTP requests for taint and multi-encoding canary scanning before `TcpStream::connect`; passive plain-HTTP `on_response` token observation. | Intercepts every TCP socket (main frames, redirects, XHR, WebSockets, OOPIFs, pre-existing Service Workers) after a single DNS resolution before `TcpStream::connect`. |

---

## 2. Compact Cross-Tab Taint, Canary & Covert-DOM Hygiene (Milestone 2)

A single shared `Arc<SessionFirewall>` (`src/taint_engine.rs`) implements both `EgressHook` and `CdpHook` in `src/main.rs` (poisoned mutexes fail closed):

1. **Pure Fixed-Capacity Taint Kernel (`TaintKernel<MAX_CTX, MAX_PROV, MAX_TABS>`, `src/taint_engine.rs`):**
   - `TaintSession` (`TaintKernel<4, 16, 16>`) is stack-only, integer-interned, zero-allocation, compile-time verified `size_of::<TaintSession>() <= 2048` bytes, and evaluates transitions in `<0.2 ms`.
   - Tracks `OriginTier` (`TrustedSensitive`, `LocalInternal`, `TrustedPublic`, `UntrustedExternal`), `taint_flags: u32` (`TAINT_FLAG_READ_UNTRUSTED`, `TAINT_FLAG_READ_UGC`, `TAINT_FLAG_OBSERVED_SENSITIVE`, `TAINT_FLAG_WRITTEN_SAME_ORIGIN`), 16-entry non-evicting provenance table, read-vs-write verb state (distinguishing clean same-origin writes from same-origin UGC-to-write `TaintedSameOriginUgcWrite`), and read-only CDN/OAuth subresource exemptions.
   - **Temporal convention (`t = 0`):** Strong-past (DejaVu / MFOTL): no context is pre-tainted at `t = 0`; `Once` taint flags and `overflow` grow monotonically.
   - **Fail-closed capacity saturation:** Exceeding `MAX_CTX` (4), `MAX_TABS` (16), or `MAX_PROV` (16 distinct tainting origins) permanently latches `overflow = true` and returns `Deny(CapacityExhausted)` with zero LRU/FIFO eviction.
   - **Multi-context egress attribution:** Optional `Proxy-Authorization` (`BrowseSieve ctx=<id>`, `Bearer ctx:<id>`, or `Basic`) targets an isolated BrowserContext; untagged `--proxy-server` sockets apply conservative active-context taint join. `TaintAction::Prompt` always fails closed to preserve MCP stdio framing; `TaintAction::Webhook` delegates asynchronously to `WebhookClient` when enabled (and fails closed when disabled).
2. **Formal Verification & Anti-Vacuity Gate (`src/taint_engine.rs`, `scripts/kani_gate.py`, `.github/workflows/ci.yml`):**
   - Four `#[cfg(kani)]` proof harnesses (`prove_context_non_interference`, `prove_fail_closed_capacity_overflow`, `prove_bounded_trace_equivalence`, `prove_inductive_rep_invariant_and_t0_recurrence`) verified against an independent zero-shared-code declarative oracle (`evaluate_trace_oracle`), with `[package.metadata.kani.flags] default-unwind = "1"`, explicit `#[kani::unwind(N)]` bounds, `kani::cover!` on every verdict branch, and compile-gated KaPilot vacuity probes (`#[cfg(vacuity_probe)] assert!(false);`).
   - `scripts/kani_gate.py` enforces `VERIFICATION:- SUCCESSFUL`, `N == M >= 1` satisfied covers, zero `UNSATISFIABLE`/`UNREACHABLE`/`UNDETERMINED`/unwinding errors, and failing vacuity probes (never disabling unwinding or default checks).
   - `tests/taint_proptest.rs` complements bounded Kani proofs with `>= 5,500` randomized shrinking differential property tests offline.
3. **Zero-Dependency Six-Encoding Canary Scanner (`src/canary.rs`):**
   - Tracks up to 16 fixed-capacity secrets (`seed_canaries` plus cookies/tokens passively observed on `TrustedSensitive` HTTP responses and AXTree replies) tagged with `source_origin` so same-origin `Cookie`/CSRF traffic never false-positives.
   - Blocks cross-origin exfiltration before `TcpStream::connect` across **plaintext**, **3-shift standard Base64**, **unpadded `base64url`**, **2-pass tolerant `%XX`/`+` URL-encoded** (surviving `%ZZ` and `100%`), **case-insensitive hex**, and **reversed** forms across URLs, non-hop headers, bounded 4 MiB POST bodies, and raw `Location`/`Refresh` redirects without ever logging secret values.
4. **Deterministic Covert-DOM & Unicode Hygiene (`src/dom_hygiene.rs`):**
   - `<0.1 ms` ASCII-fast-path UTF-8 stripping of Unicode Tag block (`U+E0000–U+E007F`), bidi overrides/isolates (`U+202A–U+202E`, `U+2066–U+2069`), and zero-width spoofing chars (`U+200B`, `U+200E`, `U+200F`, `U+2060`, `U+FEFF`), while preserving normal UTF-8, RTL prose, `U+200C` (ZWNJ), and `U+200D` (ZWJ emoji sequences).
   - Passive `DOMSnapshot.captureSnapshot` correlation with dynamic `computedStyles` column lookup, multiplicative `opacity: 0` across ancestors and `<iframe>` `contentDocumentIndex` chains, and nearest-layout `font-size: 0` / `visibility: hidden` (keeping visible `16px` children inside `font-size: 0` wrappers).
   - Audit-by-default (`hidden_css_mode: audit`), opt-in strip (`hidden_css_mode: strip`), applying the WCAG SPA whitelist (`<=80` chars for `sr-only`/controls/landmarks, `<=100` chars for `aria-live`, concise icon `aria-label`, and **visible-only** `role="dialog"`; hidden `opacity: 0` `role="dialog"` with `>120`-char prose is flagged/stripped).

---

## 3. Milestone 3: Packaging, Self-Test, Sidecar & Optional Async Webhook

1. **Optional Async HTTP/1.1 Webhook Hook (`src/webhook.rs`, BS-013):**
   - Built directly on locked `hyper 1.13.1` + `tokio::time::timeout` with **zero** new Rust crates (no TLS or ML crates in the core binary).
   - `SessionFirewall` implements default-delegating async hooks (`EgressHook::on_request_async`, `EgressHook::on_connect_async`, `CdpHook::on_client_command_async`) that acquire and **drop `std::sync::Mutex<FirewallState>` before `.await`** so slow webhooks never block concurrent proxy traffic.
   - **Deterministic blocks are never delegated:** SSRF, canary leaks, capacity exhaustion, oversized tainted queries, tainted script evaluation, and blocked CDP escape methods always deny immediately without consulting any webhook.
   - **TLS-Sidecar Requirement:** `webhook.url` MUST use plain `http://`. Any `https://` URL fails closed at config validation with an actionable error directing operators to route remote HTTPS classifiers (`StackOneHQ/defender`, `BrowseSafe-Guard`, `Northstar 4B`) through a local `http://` TLS sidecar (e.g. Envoy, Caddy, or stunnel).
   - **Fail-Closed Transport Hardening:** Rejects userinfo URLs, missing/invalid `bearer_token_env` values, static + post-DNS + dynamically registered proxy self-port targets (preventing recursion loops), any `30x` redirect (never followed), non-`200` status codes, response bodies exceeding `max_response_bytes` (`256..=65536`), timeouts (`50..=30000` ms), and malformed/ambiguous JSON.
   - **Strictly Redacted Wire Schema (`POST` `application/json`, `schema_version: 1`):**
     ```json
     {
       "schema_version": 1,
       "component": "egress",
       "reason": "tainted_cross_origin_write",
       "method": "POST",
       "target_origin": "http://trusted-mail.test:8080",
       "target_host": "trusted-mail.test",
       "target_port": 8080,
       "target_tier": "trusted_sensitive",
       "taint_flags": 1,
       "is_ugc_path": false
     }
     ```
     Response contract: HTTP `200` with `{"decision": "allow"}` or `{"decision": "deny", "reason": "optional_machine_reason"}`. Request bodies, URL paths, query strings, headers, cookies, and canaries are never representable on the wire.
2. **Built-In Red-Team Self-Test (`src/redteam.rs`, `browsesieve test [--json]`, BS-012):**
   - Runs entirely in-process over ephemeral loopback sockets (`<1 s`, zero browser/network dependencies, works inside `gcr.io/distroless/cc-debian12:nonroot` with `--network none`) exercising real `EgressProxy`, `CdpProxy`, and `SessionFirewall` against CometJacking, PleaseFix, and WebPromptTrap. Exits `0` iff `3/3` cases block with zero leaks.
   - Complemented by the live offline headless Chromium E2E suite (`tests/m3_e2e_redteam.test.mjs`), which drives compiled `target/release/browsesieve` with SSRF-validated `--resolve` rules against unmodified `fixtures/server.mjs` (3/3 exploits blocked + 5/5 SPA workflows passing).
3. **Zero-Dependency Node 22 CLI Wrapper (`cli/`, BS-011):**
   - `cli/package.json` (`type: module`, `engines.node >=22.0.0`, zero npm runtime dependencies), `cli/bin/browsesieve.mjs`, and `cli/lib/runner.mjs`.
   - Resolves the binary (`BROWSESIEVE_BIN` -> `target/release/browsesieve` -> `target/debug/browsesieve` -> `PATH`) and Chromium (`BROWSESIEVE_CHROMIUM_BIN` -> Playwright -> `PATH`), allocates distinct ephemeral ports, launches Chromium with `--proxy-server` + unconditional `--proxy-bypass-list=<-loopback>`, spawns `browsesieve run --profile playwright --log-format jsonl` (unless `--config` is passed), waits on `browsesieve_ready` on `stderr`, injects `--cdp-endpoint` (plus `BROWSESIEVE_CDP_ENDPOINT` and `BROWSESIEVE_EGRESS_PROXY`), keeps `stdout` 100% pure for child MCP JSON-RPC stdio, formats color-coded audit events to `stderr`, and tears down child, proxy, and Chromium cleanly on exit/`SIGINT`/`SIGTERM`.
4. **Distroless Sidecar & Compose Isolation (`Dockerfile`, `docker-compose.yml`, `docker/`):**
   - Multi-stage `rust:1.85-bookworm` -> `gcr.io/distroless/cc-debian12:nonroot` (`<30 MB` target, non-root UID `65532`, `ENTRYPOINT ["/usr/local/bin/browsesieve"]`).
   - Root `docker-compose.yml` plus dedicated templates `docker/compose.browser-use.yml`, `docker/compose.stagehand.yml`, `docker/compose.steel.yml`, and `docker/browsesieve.playwright.yaml`.
   - Chromium runs with `network_mode: "service:browsesieve"`, binding DevTools strictly to `127.0.0.1:9223` and routing all egress through `http://127.0.0.1:8888` with `--proxy-bypass-list=<-loopback>`, while agents connect only to `http://browsesieve:9222` (`--cdp-public-host browsesieve:9222`).

---

## 4. Target Policy Format (`browsesieve.yaml`, v1)

Every section uses strict fail-closed validation (`#[serde(deny_unknown_fields)]`, `version == 1`). Loopback entries in `ssrf.allow_hosts` MUST pin an explicit numeric port (`1..=65535`); proxy self-ports (`egress_listen`, `cdp_listen`, and loopback `upstream_cdp`) are unconditionally denied even if allowlisted.

```yaml
version: 1

ssrf:
  block_private_ips: true        # 22+ CIDRs: 0/8, 10/8, 100.64/10, 127/8, 169.254/16, 172.16/12, 192.168/16, 224/4, 240/4, ::/96, 64:ff9b::/96, fe80::/10, fc00::/7, ff00::/8, ::ffff:*
  block_file_scheme: true
  allow_hosts: []                # e.g. ["127.0.0.1:4321"] — portless loopback entries are rejected fail-closed

origins:
  trusted_sensitive:
    - "mail.google.com"
    - "github.com"
    - "*.atlassian.net"
  trusted_public:
    - "news.ycombinator.com"
  ugc_paths:
    - "github.com/*/issues/*"
    - "github.com/*/pull/*"
  allowed_origins: []            # YAML alias `allowed_egress` accepted; empty = allow public reads, gate tainted writes
  oauth_exempt_redirects:
    - "accounts.google.com"
    - "id.atlassian.com"
    - "login.microsoftonline.com"
  oauth_redirect_pairs:          # Bidirectional [rp_host, idp_host] pairs
    - ["jira-app.test", "id-sso.test"]

taint:
  on_tainted_cross_origin_write: deny    # deny | prompt | webhook (prompt always fails closed)
  on_tainted_sensitive_nav: prompt
  max_tainted_query_bytes: 512           # 1..=65536
  seed_canaries: []                      # optional >=8-byte secrets (max 16)

cdp_gates:
  block_methods:
    - "Network.getAllCookies"
    - "Storage.getCookies"
    - "DOM.setFileInputFiles"
    - "Browser.setDownloadBehavior"      # omitted in `--profile playwright` and `docker/browsesieve.playwright.yaml`
  runtime_evaluate: audit                # allow | audit | deny (default: audit; tainted contexts deny unless allow)
  runtime_call_function_on: audit        # allow | audit | deny (default: audit)
  add_script_on_new_document: audit      # allow | audit | deny (default: audit)

dom_hygiene:
  strip_unicode_control: true            # tag block, bidi overrides/isolates, zero-width spoofing (keeps ZWNJ/ZWJ)
  hidden_css_mode: audit                 # audit | strip
  min_hidden_prose_chars: 120            # 1..=100000

webhook:
  enabled: false                         # disabled by default; zero ML/TLS crates in core binary
  url: "http://127.0.0.1:9443/eval"      # plain http:// only; use local TLS sidecar for remote HTTPS endpoints
  timeout_ms: 2000                       # 50..=30000
  bearer_token_env: "WEBHOOK_TOKEN"      # optional env var name; secret never stored in YAML or logged
  max_response_bytes: 16384              # 256..=65536
```

---

## 5. Honest Security Boundaries

- **Plain-HTTP Layer-7 vs HTTPS `CONNECT` Layer-4 Gating:** `browsesieve` v0 does **not** generate a local TLS MITM CA or decrypt HTTPS payloads inside `CONNECT` tunnels.
  - On **plain HTTP**, the egress proxy enforces full Layer-7 inspection across initial URLs, `Host` headers, non-hop headers, bounded `<=4 MiB` POST bodies, XHR, WebSocket `101` upgrades, `301/302/303/307/308` `Location` redirects, and WHATWG `Refresh` headers.
  - On **HTTPS `CONNECT`**, the egress proxy enforces strict Layer-4 authority syntax, `userinfo` rejection, `Host`-vs-authority validation, `allowed_origins` `host:port` gating, cross-tab taint checks, and single-lookup post-DNS 22-CIDR + self-port SSRF blocking before `TcpStream::connect`.
- **What `browsesieve` guarantees deterministically:** No redirect-based origin escape on HTTP, no DNS-rebinding or `localhost`/metadata/self-port SSRF on HTTP or `CONNECT`, no bypass of CDP method gating via `/json/*` discovery or `Target.sendMessageToTarget` nesting, fail-closed cross-tab taint boundaries (`<=2 KB/session`, zero silent provenance eviction), pre-connect six-encoding canary leak containment, deterministic covert-Unicode and hidden-CSS hygiene, pure MCP stdout framing, and zero `Fetch.enable` collision with Playwright.
- **Playwright `connectOverCDP` & `Browser.setDownloadBehavior` note:** Default policy (`PolicyConfig::default()`) blocks `Browser.setDownloadBehavior` fail-closed. Because Playwright's `chromium.connectOverCDP()` automatically sends `Browser.setDownloadBehavior` during default-context bootstrap, Playwright deployments use `--profile playwright` (the default in `cli/` when `--config` is omitted) or `docker/browsesieve.playwright.yaml`, which block the 3 non-bootstrap escape methods (`Network.getAllCookies`, `Storage.getCookies`, `DOM.setFileInputFiles`).
- **What `browsesieve` does NOT guarantee alone:** Detecting a visible natural-language social-engineering attack that stays inside a single already-authorized read-only action. Teams needing semantic visible-text scoring can enable the optional `webhook` section and point it through a local TLS sidecar to `StackOneHQ/defender`, `BrowseSafe-Guard`, or `Northstar 4B`.
