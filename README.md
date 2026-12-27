# browsesieve

[![CI](https://github.com/ptimizeroracle/browsesieve/actions/workflows/ci.yml/badge.svg)](https://github.com/ptimizeroracle/browsesieve/actions/workflows/ci.yml)

**The Deterministic Same-Origin Policy & Egress Firewall for Browser Agents.**

`browsesieve` is a standalone, `#![forbid(unsafe_code)]`, zero-ML Rust security proxy (`<20 MB` release binary, `<30 MB` distroless Docker sidecar) for autonomous browser agents (`@playwright/mcp`, `browser-use`, `Stagehand`, `Steel`, and raw CDP fleets). It enforces deterministic network, cross-tab taint, canary egress, and covert-DOM hygiene boundaries without GPUs, SaaS APIs, or probabilistic text classifiers.

> **Status:** `v0.1.0` (Milestones 0–3 implemented). See [BACKLOG.md](./BACKLOG.md) and [docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md) for the milestone history and formal verification details.

---

## Why `browsesieve` Exists

1. **Upstream browser agents disclaim being security boundaries.** `microsoft/playwright-mcp` closes prompt-injection issues as out of scope and its `--allowed-origins` flag explicitly ignores HTTP redirects. `browser-use`'s `allowed_domains` suffered URL `userinfo` parser bypasses (`https://example.com:pass@evil.com`).
2. **Small CPU ML classifiers fail on real web pages.** Ground-truth analysis of `BrowseSafe++` (38,675 pairs) shows `91.59%` of wild injections sit in visible text, where tiny CPU encoders suffer severe recall collapse under dilution and formatting, while `<=2.87%` survive into Chromium's Accessibility Tree as hidden CSS/ARIA payloads.
3. **Catastrophic exploits abuse ambient session privilege.** Real-world browser-agent exploits (`CometJacking`, `PleaseFix`, `WebPromptTrap`) succeed by pivoting across authenticated tabs, hitting `localhost`/cloud metadata endpoints, exfiltrating Base64-encoded secrets, or abusing `opacity: 0` hidden text.

---

## Dual-Chokepoint Architecture

One static Rust binary (`<20 MB`, `<1 ms` policy checks) runs two local listeners in front of Chromium wired to one shared `Arc<SessionFirewall>`:

```mermaid
flowchart LR
    AG["Browser Agent\n(playwright-mcp / browser-use / stagehand / steel)"]
    CDP["browsesieve CDP Proxy\n(Taint State + Method Gate + AXTree Hygiene)"]
    CHR["Chromium\n(--proxy-server=127.0.0.1:8888\n--proxy-bypass-list=<-loopback>)"]
    EGR["browsesieve Egress Proxy\n(Post-DNS IP Block + 30x Redirect + Leak Check)"]
    WEB["Allowed External Origins"]
    BLK["Blocked Targets\n(localhost / RFC 1918 / 169.254.169.254)"]

    AG -- "CDP WebSocket" --> CDP
    CDP -- "Filtered CDP + AXTree" --> CHR
    CHR -- "All HTTP/HTTPS/WS + Service Workers" --> EGR
    EGR -- "Allow" --> WEB
    EGR -. "Deny at TCP Connect" .-> BLK
```

- **Local HTTP/CONNECT Egress Proxy (`--proxy-server`):** Enforces redirect-safe origin allowlists, single-lookup post-DNS 22-CIDR + self-port SSRF blocks (stopping DNS rebinding and pre-existing Service Worker leaks), and six-encoding secret/canary exfiltration checks without colliding with Playwright's `Fetch.enable`.
- **CDP WebSocket + `/json/*` Proxy (`--cdp-endpoint`):** Tracks a formally verified `<=2 KB/session` cross-tab taint state machine, gates dangerous CDP methods (`Network.getAllCookies`, `Storage.getCookies`, `DOM.setFileInputFiles`, `Browser.setDownloadBehavior`, tainted `Runtime.evaluate`), and strips unambiguous invisible Unicode / `opacity: 0` / `font-size: 0` prose while preserving WCAG `sr-only` labels.

See [docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md) for the full design, `browsesieve.yaml` v1 schema, and webhook contract.

---

## Quick Start

### 1. Build & Run the Built-In 3-Exploit Red-Team Self-Test

```bash
# Build the locked release binary (<20 MB, #![forbid(unsafe_code)])
cargo build --release --locked

# Run the built-in self-contained 3-exploit red-team matrix (CometJacking, PleaseFix, WebPromptTrap)
./target/release/browsesieve test

# Machine-readable JSON output for CI gates (exits 0 iff 3/3 exploits are blocked)
./target/release/browsesieve test --json
```

### 2. Local IDE Developers (Zero-Config Node 22 CLI Wrapper)

The thin zero-dependency wrapper under [`cli/`](./cli/package.json) automatically spawns local headless Chromium with `--proxy-server` and `--proxy-bypass-list=<-loopback>`, starts `browsesieve run --profile playwright --log-format jsonl`, waits for `browsesieve_ready`, injects `--cdp-endpoint`, keeps `stdout` 100% dedicated to child stdio (MCP JSON-RPC), and streams color-coded audit events to `stderr`:

```bash
# Wrap @playwright/mcp from a local checkout
node cli/bin/browsesieve.mjs -- npx @playwright/mcp

# Or once installed via npm / bin link
npx browsesieve -- npx @playwright/mcp

# Custom policy file or explicit binary overrides
BROWSESIEVE_BIN=./target/release/browsesieve \
  node cli/bin/browsesieve.mjs --config ./docker/browsesieve.playwright.yaml -- npx @playwright/mcp

# Delegate directly to the Rust CLI subcommands
node cli/bin/browsesieve.mjs test --json
node cli/bin/browsesieve.mjs run --profile playwright --log-format tty
```

### 3. Distroless Docker Sidecar & Fleet Compose Templates (`<30 MB`, Non-Root UID `65532`)

```bash
# Build the multi-stage rust:1.85-bookworm -> gcr.io/distroless/cc-debian12:nonroot image
docker build -t browsesieve:local .

# Verify the offline 3-exploit self-test directly inside the distroless image
docker run --rm --network none browsesieve:local test --json

# Base sidecar + isolated Chromium (network_mode: "service:browsesieve")
docker compose up --build

# Framework-specific sidecar templates
docker compose -f docker/compose.browser-use.yml up --build
docker compose -f docker/compose.stagehand.yml up --build
docker compose -f docker/compose.steel.yml up --build
```

In every Compose template, Chromium runs with `network_mode: "service:browsesieve"`, binding DevTools strictly to `127.0.0.1:9223` (unreachable from agent containers) and forcing all egress through `http://127.0.0.1:8888` with `--proxy-bypass-list=<-loopback>`. Agents connect exclusively to `http://browsesieve:9222`.

---

## Verification & Test Commands

```bash
# Rust formatting, strict clippy, default pure-Rust unit/integration tests (no Node/Chromium required), and Kani gate unit tests
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --lib --tests
python3 -B -m unittest discover -s tests -p "test_kani_gate.py" -v

# Live offline Chromium E2E tier (requires Node 22 + Playwright Chromium on NODE_PATH)
cargo test --locked --features live-chromium-e2e --test chromium_playwright_e2e --test m2_firewall_integration

# Full Milestone 3 Chromium E2E, 5-SPA usability, CLI wrapper, and static CI guard suite
cargo build --release --locked
node --test tests/m3_e2e_redteam.test.mjs

# Kani 0.68.0 bounded model checking + KaPilot vacuity gate (all 4 taint_engine harnesses)
python3 scripts/kani_gate.py \
  --harness prove_context_non_interference \
  --harness prove_fail_closed_capacity_overflow \
  --harness prove_bounded_trace_equivalence \
  --harness prove_inductive_rep_invariant_and_t0_recurrence
```

---

## Optional External Webhook Hook (`webhook`)

`browsesieve` carries **zero ML or TLS crates** in the core binary. Teams needing optional external visible-prose classification (`StackOneHQ/defender`, `BrowseSafe-Guard`, `Northstar 4B`) or out-of-band human approval on tainted writes/navigations can opt into the async HTTP/1.1 webhook in `browsesieve.yaml`:

- **Disabled by default** (`webhook.enabled: false`).
- **Plain `http://` only:** `https://` URLs fail closed at startup; point `webhook.url` at a local TLS sidecar (Envoy, Caddy, stunnel) to reach remote HTTPS classifiers.
- **Strictly redacted payload:** Sends only origin-level metadata (`schema_version`, `component`, `reason`, `method`, `target_origin`, `target_host`, `target_port`, `target_tier`, `taint_flags`, `is_ugc_path`) — zero request bodies, paths, queries, headers, cookies, or canaries.
- **Deterministic blocks are never delegated:** SSRF, canary leaks, capacity overflow, oversized tainted queries, tainted script evaluation, and blocked CDP escape methods always fail closed without consulting any webhook.

---

## Honest Security Boundaries & Non-Goals (v0)

- **Plain-HTTP Layer-7 vs HTTPS `CONNECT` Layer-4:** `browsesieve` v0 does not install a MITM TLS CA. Plain HTTP gets full Layer-7 URL/header/body/redirect/canary inspection; HTTPS `CONNECT` gets Layer-4 authority validation, `userinfo` denial, origin allowlisting, cross-tab taint gating, and single-lookup post-DNS 22-CIDR + self-port SSRF blocking.
- **No bundled ML / ONNX classifier:** Visible natural-language social-engineering attacks staying inside a single already-authorized read-only action are outside deterministic core scope and belong in the optional external webhook.
- **No framework lock-in & zero external repo coupling:** 100% standalone Apache-2.0 Rust binary + zero-dependency Node 22 CLI wrapper.

---

## License

Apache-2.0
