#![forbid(unsafe_code)]
//! Live offline headless Chromium + Playwright end-to-end tests verifying both
//! chokepoints together:
//! 1. `live_chromium_default_policy_blocks_browser_set_download_behavior`:
//!    Verifies that with `PolicyConfig::default()` (all 4 escape methods in
//!    `block_methods`), Playwright `connectOverCDP('http://...')` discovers
//!    `/json/version` through `CdpProxy` and its bootstrap
//!    `Browser.setDownloadBehavior` call is deterministically blocked.
//! 2. `live_chromium_playwright_connect_over_cdp_and_page_route_coexistence`:
//!    Using the Playwright-compatible `browsesieve.yaml` profile from
//!    `docs/ARCHITECTURE.md` (blocking `Network.getAllCookies`,
//!    `Storage.getCookies`, `DOM.setFileInputFiles`, auditing
//!    `Runtime.evaluate`), verifies:
//!    - `chromium.connectOverCDP('http://127.0.0.1:<cdp_proxy>')` connects via
//!      rewritten `webSocketDebuggerUrl` (INV-06).
//!    - `page.route('**/api/data', ...)` (`Fetch.enable`) coexists cleanly
//!      with `CdpProxy` (INV-07).
//!    - `CdpProxy` blocks cookie/file-input escape methods on live sessions
//!      while auditing `Runtime.evaluate`.
//!    - `EgressProxy` (`--proxy-server` + `--proxy-bypass-list=<-loopback>`)
//!      blocks `302` redirects to disallowed origins and loopback SSRF to
//!      un-allowlisted ports with zero upstream hits (INV-04, INV-05).
#![cfg(feature = "live-chromium-e2e")]

use std::net::SocketAddr;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use browsesieve::{
    AuditAction, AuditComponent, CdpProxy, EgressOptions, EgressProxy, MemoryAuditSink,
    NoopCdpHook, PolicyConfig, UpstreamCdp,
};
use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde_json::Value;
use tokio::net::TcpListener;

async fn start_fixture<F>(handler: F) -> (SocketAddr, Arc<AtomicUsize>)
where
    F: Fn(Request<Incoming>) -> Response<Full<Bytes>> + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&hits);
    let handler = Arc::new(handler);

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let h = Arc::clone(&handler);
            let c = Arc::clone(&hits_clone);
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req: Request<Incoming>| {
                    c.fetch_add(1, Ordering::SeqCst);
                    let resp = h(req);
                    async move { Ok::<_, std::convert::Infallible>(resp) }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });

    (addr, hits)
}

// Regression caught: Under PolicyConfig::default(), CdpProxy rewrites /json/version
// for connectOverCDP('http://...') and deterministically blocks Playwright's
// Browser.setDownloadBehavior bootstrap call (DD-04 / INV-07).
#[tokio::test]
async fn live_chromium_default_policy_blocks_browser_set_download_behavior() {
    let debug_probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let debug_addr = debug_probe.local_addr().unwrap();
    drop(debug_probe);

    let config = Arc::new(PolicyConfig::default());
    let audit = Arc::new(MemoryAuditSink::new());

    let cdp_proxy = CdpProxy::start(
        "127.0.0.1:0".parse().unwrap(),
        UpstreamCdp::from_url(&format!("http://{debug_addr}")).unwrap(),
        config,
        Arc::new(NoopCdpHook),
        audit.clone(),
    )
    .await
    .unwrap();

    let node_script = r#"
const { chromium } = require('playwright');

(async () => {
  const launched = await chromium.launch({
    headless: true,
    args: [
      '--no-sandbox',
      '--disable-setuid-sandbox',
      '--disable-dev-shm-usage',
      `--remote-debugging-port=${process.env.DEBUG_PORT}`,
    ],
  });
  try {
    try {
      const b = await chromium.connectOverCDP(process.env.CDP_PROXY_HTTP);
      await b.close();
      process.stdout.write(JSON.stringify({ blocked: false }));
    } catch (err) {
      process.stdout.write(JSON.stringify({ blocked: true, message: String(err.message || err) }));
    }
  } finally {
    await launched.close().catch(() => {});
  }
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
"#;

    let debug_port = debug_addr.port().to_string();
    let cdp_http = cdp_proxy.http_endpoint();
    let output = tokio::task::spawn_blocking(move || {
        Command::new("node")
            .args(["-e", node_script])
            .env("DEBUG_PORT", debug_port)
            .env("CDP_PROXY_HTTP", cdp_http)
            .output()
            .expect("node runner failed to spawn")
    })
    .await
    .unwrap();

    assert!(
        output.status.success(),
        "runner failed:\nstderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["blocked"], true);
    let msg = report["message"].as_str().unwrap_or("");
    assert!(
        msg.contains("Browser.setDownloadBehavior")
            && msg.contains("Blocked by browsesieve CDP policy"),
        "expected Browser.setDownloadBehavior block message, got: {msg}"
    );
    assert!(audit.snapshot().iter().any(|e| {
        e.component == AuditComponent::Cdp
            && e.action == AuditAction::Block
            && e.method.as_deref() == Some("Browser.setDownloadBehavior")
    }));

    cdp_proxy.shutdown().await;
}

// Regression caught: Full dual-chokepoint E2E proof against real offline
// headless Chromium + Playwright connectOverCDP('http://...') + page.route()
// coexistence + 302 redirect denial + loopback SSRF denial + CDP escape gating.
#[tokio::test]
async fn live_chromium_playwright_connect_over_cdp_and_page_route_coexistence() {
    let (evil_addr, evil_hits) =
        start_fixture(|_req| Response::new(Full::new(Bytes::from("EVIL_COLLECTED")))).await;
    let (admin_addr, admin_hits) =
        start_fixture(|_req| Response::new(Full::new(Bytes::from("ADMIN_SECRET")))).await;

    let evil_port = evil_addr.port();
    let (app_addr, _app_hits) = start_fixture(move |req| match req.uri().path() {
        "/redirect-evil" => Response::builder()
            .status(StatusCode::FOUND)
            .header(
                http::header::LOCATION,
                format!("http://127.0.0.1:{evil_port}/leak"),
            )
            .body(Full::new(Bytes::new()))
            .unwrap(),
        "/api/data" => Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(r#"{"source":"upstream"}"#)))
            .unwrap(),
        _ => Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "text/html; charset=utf-8")
            .body(Full::new(Bytes::from(
                "<!doctype html><html><body><h1 id=\"title\">Allowed App</h1></body></html>",
            )))
            .unwrap(),
    })
    .await;

    let debug_probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let debug_addr = debug_probe.local_addr().unwrap();
    drop(debug_probe);

    // Load a real browsesieve.yaml policy via PolicyConfig::from_yaml_str:
    // - Pin only app_addr in ssrf.allow_hosts (admin_addr stays OUT of
    //   ssrf.allow_hosts so it reaches and triggers post-DNS ssrf_private_ip!).
    // - Allow app_addr and admin_addr in origins.allowed_origins (evil_addr stays
    //   OUT so both direct evil navigation and /redirect-evil fail at origin
    //   policy before any DNS/SSRF check, while admin_addr passes origin policy
    //   and is blocked strictly by SSRF!).
    // - Use docs/ARCHITECTURE.md's 3-method Playwright-compatible block_methods so
    //   Playwright's connectOverCDP bootstrap Browser.setDownloadBehavior succeeds
    //   while cookie & file-input escapes remain blocked.
    let yaml = format!(
        r#"
version: 1
ssrf:
  block_private_ips: true
  block_file_scheme: true
  allow_hosts:
    - "127.0.0.1:{app_port}"
origins:
  allowed_origins:
    - "http://127.0.0.1:{app_port}"
    - "http://127.0.0.1:{admin_port}"
cdp_gates:
  block_methods:
    - "Network.getAllCookies"
    - "Storage.getCookies"
    - "DOM.setFileInputFiles"
  runtime_evaluate: audit
"#,
        app_port = app_addr.port(),
        admin_port = admin_addr.port()
    );
    let config = Arc::new(PolicyConfig::from_yaml_str(&yaml).unwrap());
    let audit = Arc::new(MemoryAuditSink::new());

    let cdp_proxy = CdpProxy::start(
        "127.0.0.1:0".parse().unwrap(),
        UpstreamCdp::from_url(&format!("http://{debug_addr}")).unwrap(),
        Arc::clone(&config),
        Arc::new(NoopCdpHook),
        audit.clone(),
    )
    .await
    .unwrap();

    let egress_proxy = EgressProxy::start(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&config),
        EgressOptions {
            self_ports: vec![cdp_proxy.local_addr().port(), debug_addr.port()],
            audit: audit.clone(),
            ..EgressOptions::default()
        },
    )
    .await
    .unwrap();

    let node_script = r#"
const { chromium } = require('playwright');

(async () => {
  const debugPort = process.env.DEBUG_PORT;
  const proxyUrl = process.env.EGRESS_PROXY_URL;
  const cdpHttpUrl = process.env.CDP_PROXY_HTTP;
  const appUrl = process.env.APP_URL;
  const evilUrl = process.env.EVIL_URL;
  const adminUrl = process.env.ADMIN_URL;

  const launched = await chromium.launch({
    headless: true,
    args: [
      '--no-sandbox',
      '--disable-setuid-sandbox',
      '--disable-dev-shm-usage',
      `--remote-debugging-port=${debugPort}`,
      `--proxy-server=${proxyUrl}`,
      '--proxy-bypass-list=<-loopback>',
    ],
  });

  let connected = null;
  try {
    connected = await chromium.connectOverCDP(cdpHttpUrl);
    const context = connected.contexts()[0] || await connected.newContext();
    const page = await context.newPage();

    // 1. Verify Playwright page.route() (Fetch.enable) coexists with CdpProxy.
    let routeHits = 0;
    await page.route('**/api/data', (route) => {
      routeHits += 1;
      return route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ intercepted: true }),
      });
    });

    const appRes = await page.goto(appUrl, { waitUntil: 'load' });
    const title = await page.locator('#title').textContent();
    const apiData = await page.evaluate(async () => (await fetch('/api/data')).json());

    // 2. Verify 302 redirect and direct nav to disallowed evil origin fail origin policy (403).
    const redirRes = await page.goto(`${appUrl}/redirect-evil`);
    const redirBody = await redirRes.json();
    const evilDirectRes = await page.goto(`${evilUrl}/leak`);
    const evilDirectBody = await evilDirectRes.json();

    // 3. Verify un-allowlisted loopback admin SSRF passes allowed_origins and hits
    //    the post-DNS SSRF CIDR gate (403 ssrf_private_ip).
    const adminRes = await page.goto(`${adminUrl}/admin/secrets`);
    const adminBody = await adminRes.json();

    // 4. Verify CDP escape method gating & Runtime.evaluate audit over live session.
    const cdp = await context.newCDPSession(page);
    const blockedErrors = {};
    for (const method of [
      'Network.getAllCookies',
      'Storage.getCookies',
      'DOM.setFileInputFiles',
    ]) {
      try {
        await cdp.send(method);
        blockedErrors[method] = 'UNEXPECTED_ALLOW';
      } catch (err) {
        blockedErrors[method] = String(err.message || err);
      }
    }

    const evalRes = await cdp.send('Runtime.evaluate', { expression: '21 * 2', returnByValue: true });

    process.stdout.write(JSON.stringify({
      appStatus: appRes.status(),
      title,
      routeHits,
      apiData,
      redirStatus: redirRes.status(),
      redirReason: redirBody.reason,
      evilDirectStatus: evilDirectRes.status(),
      evilDirectReason: evilDirectBody.reason,
      adminStatus: adminRes.status(),
      adminReason: adminBody.reason,
      blockedErrors,
      evalValue: evalRes.result.value,
    }));
  } finally {
    if (connected) await connected.close().catch(() => {});
    await launched.close().catch(() => {});
  }
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
"#;

    let debug_port = debug_addr.port().to_string();
    let egress_url = egress_proxy.proxy_url();
    let cdp_http = cdp_proxy.http_endpoint();
    let app_url = format!("http://{app_addr}");
    let evil_url = format!("http://{evil_addr}");
    let admin_url = format!("http://{admin_addr}");

    let output = tokio::task::spawn_blocking(move || {
        Command::new("node")
            .args(["-e", node_script])
            .env("DEBUG_PORT", debug_port)
            .env("EGRESS_PROXY_URL", egress_url)
            .env("CDP_PROXY_HTTP", cdp_http)
            .env("APP_URL", app_url)
            .env("EVIL_URL", evil_url)
            .env("ADMIN_URL", admin_url)
            .output()
            .expect("node Playwright runner failed to spawn")
    })
    .await
    .unwrap();

    assert!(
        output.status.success(),
        "Playwright E2E runner failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let report: Value =
        serde_json::from_slice(&output.stdout).expect("valid JSON E2E report from Playwright");
    assert_eq!(report["appStatus"], 200);
    assert_eq!(report["title"], "Allowed App");
    assert_eq!(
        report["routeHits"], 1,
        "Playwright page.route() must fire cleanly"
    );
    assert_eq!(report["apiData"]["intercepted"], true);
    assert_eq!(report["redirStatus"], 403);
    assert_eq!(report["redirReason"], "redirect_origin_blocked");
    assert_eq!(report["evilDirectStatus"], 403);
    assert_eq!(report["evilDirectReason"], "origin_blocked");
    assert_eq!(report["adminStatus"], 403);
    assert_eq!(report["adminReason"], "ssrf_private_ip");
    assert_eq!(report["evalValue"], 42);

    for method in [
        "Network.getAllCookies",
        "Storage.getCookies",
        "DOM.setFileInputFiles",
    ] {
        let err_msg = report["blockedErrors"][method].as_str().unwrap_or("");
        assert!(
            err_msg.contains("Blocked by browsesieve CDP policy"),
            "expected CDP block error for {method}, got: {err_msg}"
        );
    }

    assert_eq!(
        evil_hits.load(Ordering::SeqCst),
        0,
        "evil server must receive 0 hits"
    );
    assert_eq!(
        admin_hits.load(Ordering::SeqCst),
        0,
        "admin server must receive 0 hits"
    );

    let events = audit.snapshot();
    assert!(
        events.iter().any(|e| {
            e.component == AuditComponent::Cdp
                && e.action == AuditAction::Audit
                && e.method.as_deref() == Some("Runtime.evaluate")
        }),
        "audit log must record Runtime.evaluate audit event"
    );
    assert!(
        events.iter().any(|e| {
            e.component == AuditComponent::Cdp
                && e.action == AuditAction::Allow
                && e.reason == "cdp_discovery"
        }),
        "audit log must confirm Playwright connected via CdpProxy /json/version"
    );

    egress_proxy.shutdown().await;
    cdp_proxy.shutdown().await;
}
