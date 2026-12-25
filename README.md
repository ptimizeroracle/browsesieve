# browsesieve

**The Deterministic Same-Origin Policy & Egress Firewall for Browser Agents.**

`browsesieve` is a standalone, zero-ML Rust security proxy for autonomous browser agents (`playwright-mcp`, `browser-use`, `Stagehand`, `Steel`, and raw CDP fleets). It enforces deterministic network, cross-tab taint, and hidden-DOM hygiene boundaries without requiring GPUs, SaaS APIs, or probabilistic text classifiers.

> **Status:** `v0.0.0` (Pre-Build Validation Phase). See [BACKLOG.md](./BACKLOG.md) for the milestone plan starting with the 3-exploit reproducible bypass harness.

---

## Why `browsesieve` Exists

1. **Upstream browser agents disclaim being security boundaries.** `microsoft/playwright-mcp` closes prompt-injection issues as out of scope and its `--allowed-origins` flag explicitly ignores HTTP redirects. `browser-use`'s `allowed_domains` suffered URL `userinfo` parser bypasses (`https://example.com:pass@evil.com`).
2. **Small CPU ML classifiers fail on real web pages.** Ground-truth analysis of `BrowseSafe++` (38,675 pairs) shows `91.59%` of wild injections sit in visible text, where tiny CPU encoders suffer severe recall collapse under dilution and formatting, while `<=2.87%` survive into Chromium's Accessibility Tree as hidden CSS/ARIA payloads.
3. **Catastrophic exploits abuse ambient session privilege.** Real-world browser-agent exploits (`CometJacking`, `PleaseFix`, `WebPromptTrap`) succeed by pivoting across authenticated tabs, hitting `localhost`/cloud metadata endpoints, exfiltrating Base64-encoded secrets, or abusing `opacity: 0` hidden text.

---

## Dual-Chokepoint Architecture

One static Rust binary (`<20 MB`, `<1 ms` policy checks) runs two local ports in front of Chromium:

```mermaid
flowchart LR
    AG["Browser Agent\n(playwright-mcp / browser-use / stagehand)"]
    CDP["browsesieve CDP Proxy\n(Taint State + Method Gate + AXTree Hygiene)"]
    CHR["Chromium\n(--proxy-server=127.0.0.1:8888)"]
    EGR["browsesieve Egress Proxy\n(Post-DNS IP Block + 30x Redirect + Leak Check)"]
    WEB["Allowed External Origins"]
    BLK["Blocked Targets\n(localhost / RFC 1918 / 169.254.169.254)"]

    AG -- "CDP WebSocket" --> CDP
    CDP -- "Filtered CDP + AXTree" --> CHR
    CHR -- "All HTTP/HTTPS/WS + Service Workers" --> EGR
    EGR -- "Allow" --> WEB
    EGR -. "Deny at TCP Connect" .-> BLK
```

- **Local HTTP/CONNECT Egress Proxy (`--proxy-server`):** Enforces redirect-safe origin allowlists, post-DNS TCP-connect IP/CIDR SSRF blocks (stopping DNS rebinding and pre-existing Service Worker leaks), and Base64/hex/URL-encoded secret exfil checks without colliding with Playwright's `Fetch.enable`.
- **CDP WebSocket Proxy (`--cdp-endpoint`):** Tracks `~2 KB/session` cross-tab taint state, gates dangerous CDP methods (`Runtime.evaluate`, `Network.getAllCookies`, `DOM.setFileInputFiles`), and strips unambiguous invisible Unicode / `opacity: 0` prose while whitelisting WCAG `sr-only` accessibility patterns.

See [docs/ARCHITECTURE.md](./docs/ARCHITECTURE.md) for the full design and policy format.

---

## Target Ergonomics (v0)

```bash
# Local IDE developers (zero-config wrapper)
npx browsesieve -- npx @playwright/mcp

# Headless Docker / K8s browser fleets (browser-use, Stagehand, Steel)
# Point agent CDP client to ws://browsesieve:9222 and Chromium --proxy-server to http://browsesieve:8888
```

---

## Non-Goals (v0)

- **No bundled ML / ONNX classifier.** Visible-prose semantic detection is explicitly out of core scope and delegated to optional external hooks (`StackOneHQ/defender`, `BrowseSafe-Guard`, `Northstar 4B`).
- **No framework lock-in.** Works identically across `playwright-mcp`, `browser-use`, `Stagehand`, `Steel`, and raw CDP clients.
- **No external repo dependencies.** 100% standalone Rust codebase.

---

## License

Apache-2.0
