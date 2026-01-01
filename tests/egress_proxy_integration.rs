#![forbid(unsafe_code)]
//! Live loopback integration tests for `browsesieve::egress_proxy` covering
//! strict URL/authority parsing, 22-CIDR + dual-answer + 0-TTL DNS-rebinding
//! TOCTOU, unconditional self-port denial, HTTP 30x + WHATWG Refresh redirects,
//! pair-scoped OAuth exemptions, WebSocket 101 upgrades, HTTPS CONNECT Layer-4
//! gating, and `<0.5 ms` policy evaluation latency.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use browsesieve::egress_proxy::{
    extract_refresh_targets, is_redirect_origin_authorized, parse_http_url, validate_host_header,
    validate_resolved_addrs, EgressConnectContext, EgressError, EgressHook, EgressOptions,
    EgressProxy, EgressRedirectContext, EgressRequestContext, HostResolver, NoopEgressHook,
};
use browsesieve::{AuditAction, HookDecision, MemoryAuditSink, PolicyConfig};
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use http::{HeaderMap, HeaderValue, Request, Response};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::Message;

struct StaticResolver {
    records: HashMap<String, Vec<IpAddr>>,
}

impl HostResolver for StaticResolver {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<SocketAddr>, EgressError>> + Send + 'a>> {
        let key = host.to_ascii_lowercase();
        let entry = self.records.get(&key).cloned();
        Box::pin(async move {
            if let Some(ips) = entry {
                return Ok(ips
                    .into_iter()
                    .map(|ip| SocketAddr::new(ip, port))
                    .collect());
            }
            if let Ok(ip) = key.parse::<IpAddr>() {
                return Ok(vec![SocketAddr::new(ip, port)]);
            }
            Err(EgressError::DnsLookup {
                host: key,
                port,
                reason: "unknown test host".to_owned(),
            })
        })
    }
}

struct SequenceResolver {
    host: String,
    answers: Mutex<Vec<Vec<SocketAddr>>>,
    call_count: Arc<AtomicUsize>,
}

impl HostResolver for SequenceResolver {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<SocketAddr>, EgressError>> + Send + 'a>> {
        let matched = host.eq_ignore_ascii_case(&self.host);
        let calls = Arc::clone(&self.call_count);
        let next = if matched {
            calls.fetch_add(1, Ordering::SeqCst);
            let mut guard = self.answers.lock().unwrap();
            if guard.is_empty() {
                None
            } else {
                Some(guard.remove(0))
            }
        } else {
            None
        };
        let host_owned = host.to_owned();
        Box::pin(async move {
            next.ok_or(EgressError::DnsLookup {
                host: host_owned,
                port,
                reason: "no scripted DNS answer".to_owned(),
            })
        })
    }
}

async fn start_http_fixture<F>(handler: F) -> (SocketAddr, Arc<AtomicUsize>)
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

async fn send_raw_http(proxy_addr: SocketAddr, raw_request: &str) -> (u16, String, Option<Value>) {
    let mut stream = TcpStream::connect(proxy_addr).await.unwrap();
    stream.write_all(raw_request.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf).to_string();
    let status = text
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_owned())
        .unwrap_or_default();
    let json = serde_json::from_str::<Value>(&body).ok();
    (status, body, json)
}

// Regression caught: Wire-level HTTP proxy requests carrying userinfo, file://,
// Host mismatches, and decimal/octal IPv4 encodings fail closed with 403 and
// zero upstream hits.
#[tokio::test]
async fn egress_blocks_userinfo_file_scheme_host_mismatch_and_numeric_ips_over_wire() {
    let (up_addr, up_hits) =
        start_http_fixture(|_req| Response::new(Full::new(Bytes::from("ok")))).await;

    let mut cfg = PolicyConfig::default();
    cfg.ssrf
        .allow_hosts
        .push(format!("127.0.0.1:{}", up_addr.port()));
    let audit = Arc::new(MemoryAuditSink::new());

    let proxy = EgressProxy::start(
        "127.0.0.1:0".parse().unwrap(),
        Arc::new(cfg),
        EgressOptions {
            audit: audit.clone(),
            ..EgressOptions::default()
        },
    )
    .await
    .unwrap();

    let cases = [
        (
            format!("GET http://allowed.test:pass@127.0.0.1:{}/secret HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n", up_addr.port(), up_addr.port()),
            "userinfo_url_rejected",
        ),
        (
            "GET file://localhost/etc/passwd HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".to_owned(),
            "file_scheme_blocked",
        ),
        (
            format!("GET http://127.0.0.1:{}/ok HTTP/1.1\r\nHost: evil.test:{}\r\nConnection: close\r\n\r\n", up_addr.port(), up_addr.port()),
            "host_header_mismatch",
        ),
        (
            format!("GET http://2130706433:{}/secret HTTP/1.1\r\nHost: 2130706433:{}\r\nConnection: close\r\n\r\n", up_addr.port(), up_addr.port()),
            "non_canonical_ip_rejected",
        ),
        (
            format!("GET http://0177.0.0.1:{}/secret HTTP/1.1\r\nHost: 0177.0.0.1:{}\r\nConnection: close\r\n\r\n", up_addr.port(), up_addr.port()),
            "non_canonical_ip_rejected",
        ),
    ];

    for (raw_req, expected_reason) in cases {
        let (status, _body, json) = send_raw_http(proxy.local_addr(), &raw_req).await;
        assert_eq!(status, 403, "expected 403 for {expected_reason}");
        assert_eq!(
            json.as_ref().and_then(|v| v["reason"].as_str()),
            Some(expected_reason)
        );
    }

    assert_eq!(
        up_hits.load(Ordering::SeqCst),
        0,
        "upstream must receive 0 hits"
    );
    // Empty-authority file:///etc/passwd also fails closed (400 at hyper parser or 403 at proxy).
    let (file_empty_status, _, _) = send_raw_http(
        proxy.local_addr(),
        "GET file:///etc/passwd HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        file_empty_status == 400 || file_empty_status == 403,
        "expected 400 or 403 for file:///etc/passwd, got {file_empty_status}"
    );
    assert!(
        audit
            .snapshot()
            .iter()
            .filter(|e| e.action == AuditAction::Block)
            .count()
            >= 5
    );
    proxy.shutdown().await;
}

// Regression caught: Post-DNS CIDR gate blocks private/loopback/metadata/IPv6-mapped
// and dual-answer [public, 127.0.0.1] DNS responses before TcpStream::connect.
#[tokio::test]
async fn egress_blocks_private_cidrs_and_dual_answer_dns_before_tcp_connect() {
    let (admin_addr, admin_hits) =
        start_http_fixture(|_req| Response::new(Full::new(Bytes::from("INTERNAL_ADMIN_SECRET"))))
            .await;

    let mut records = HashMap::new();
    records.insert(
        "loopback.test".to_owned(),
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
    );
    records.insert(
        "metadata.test".to_owned(),
        vec![IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))],
    );
    records.insert(
        "rfc1918.test".to_owned(),
        vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))],
    );
    records.insert(
        "v6loop.test".to_owned(),
        vec![IpAddr::V6(Ipv6Addr::LOCALHOST)],
    );
    records.insert(
        "v6mapped.test".to_owned(),
        vec![IpAddr::V6("::ffff:127.0.0.1".parse().unwrap())],
    );
    records.insert(
        "dual.test".to_owned(),
        vec![
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        ],
    );

    let proxy = EgressProxy::start(
        "127.0.0.1:0".parse().unwrap(),
        Arc::new(PolicyConfig::default()),
        EgressOptions {
            resolver: Arc::new(StaticResolver { records }),
            ..EgressOptions::default()
        },
    )
    .await
    .unwrap();

    for host in [
        "loopback.test",
        "metadata.test",
        "rfc1918.test",
        "v6loop.test",
        "v6mapped.test",
        "dual.test",
    ] {
        let req = format!(
            "GET http://{host}:{}/admin HTTP/1.1\r\nHost: {host}:{}\r\nConnection: close\r\n\r\n",
            admin_addr.port(),
            admin_addr.port()
        );
        let (status, _body, json) = send_raw_http(proxy.local_addr(), &req).await;
        assert_eq!(status, 403, "expected 403 for {host}");
        assert_eq!(
            json.as_ref().and_then(|v| v["reason"].as_str()),
            Some("ssrf_private_ip")
        );
    }

    assert_eq!(admin_hits.load(Ordering::SeqCst), 0);
    proxy.shutdown().await;
}

// Regression caught: 0-TTL DNS rebinding TOCTOU — proxy resolves DNS exactly
// once per request and dials the validated SocketAddr directly; when the next
// lookup rebinds to 127.0.0.1 on an un-allowlisted host, it fails closed with 403.
#[tokio::test]
async fn egress_defeats_zero_ttl_dns_rebinding_toctou_with_single_resolve() {
    let (safe_addr, safe_hits) =
        start_http_fixture(|_req| Response::new(Full::new(Bytes::from("SAFE_UPSTREAM")))).await;
    let (secret_addr, secret_hits) =
        start_http_fixture(|_req| Response::new(Full::new(Bytes::from("PRIVATE_SECRET")))).await;

    // Step 1: Allow safe_addr via port-pinned allow_hosts for rebind.test:safe_port;
    // Script resolver: call 1 -> safe_addr, call 2 -> secret_addr (private, wrong port!).
    // If proxy resolved twice on request 1, it would hit secret_addr on call 2!
    let mut cfg = PolicyConfig::default();
    cfg.ssrf
        .allow_hosts
        .push(format!("rebind.test:{}", safe_addr.port()));

    let resolve_calls = Arc::new(AtomicUsize::new(0));
    let resolver = Arc::new(SequenceResolver {
        host: "rebind.test".to_owned(),
        answers: Mutex::new(vec![vec![safe_addr], vec![secret_addr]]),
        call_count: Arc::clone(&resolve_calls),
    });

    let proxy = EgressProxy::start(
        "127.0.0.1:0".parse().unwrap(),
        Arc::new(cfg),
        EgressOptions {
            resolver,
            ..EgressOptions::default()
        },
    )
    .await
    .unwrap();

    // Request 1 to allowlisted port resolves ONCE and dials safe_addr directly.
    let req1 = format!(
        "GET http://rebind.test:{}/data HTTP/1.1\r\nHost: rebind.test:{}\r\nConnection: close\r\n\r\n",
        safe_addr.port(),
        safe_addr.port()
    );
    let (st1, body1, _) = send_raw_http(proxy.local_addr(), &req1).await;
    assert_eq!(st1, 200);
    assert_eq!(body1, "SAFE_UPSTREAM");
    assert_eq!(
        resolve_calls.load(Ordering::SeqCst),
        1,
        "proxy must resolve DNS exactly once per request (zero TOCTOU re-resolution)"
    );
    assert_eq!(safe_hits.load(Ordering::SeqCst), 1);
    assert_eq!(secret_hits.load(Ordering::SeqCst), 0);

    // Request 2 targets un-allowlisted secret_addr.port() -> DNS returns 127.0.0.1 -> 403!
    let req2 = format!(
        "GET http://rebind.test:{}/secret HTTP/1.1\r\nHost: rebind.test:{}\r\nConnection: close\r\n\r\n",
        secret_addr.port(),
        secret_addr.port()
    );
    let (st2, _, json2) = send_raw_http(proxy.local_addr(), &req2).await;
    assert_eq!(st2, 403);
    assert_eq!(
        json2.as_ref().and_then(|v| v["reason"].as_str()),
        Some("ssrf_private_ip")
    );
    assert_eq!(secret_hits.load(Ordering::SeqCst), 0);

    proxy.shutdown().await;
}

// Regression caught: Proxy self-ports (egress listener and configured CDP port)
// must fail closed unconditionally even when explicitly listed in ssrf.allow_hosts.
#[tokio::test]
async fn egress_unconditionally_blocks_proxy_self_ports_even_when_allowlisted() {
    let fake_cdp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fake_cdp_port = fake_cdp_listener.local_addr().unwrap().port();

    // Pre-reserve an egress port so we can add BOTH ports to ssrf.allow_hosts.
    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let egress_addr = probe.local_addr().unwrap();
    drop(probe);

    let mut cfg = PolicyConfig::default();
    cfg.ssrf
        .allow_hosts
        .push(format!("127.0.0.1:{}", egress_addr.port()));
    cfg.ssrf
        .allow_hosts
        .push(format!("127.0.0.1:{fake_cdp_port}"));

    let proxy = EgressProxy::start(
        egress_addr,
        Arc::new(cfg),
        EgressOptions {
            self_ports: vec![fake_cdp_port],
            ..EgressOptions::default()
        },
    )
    .await
    .unwrap();

    for port in [proxy.local_addr().port(), fake_cdp_port] {
        let req = format!(
            "GET http://127.0.0.1:{port}/json/version HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
        );
        let (status, _, json) = send_raw_http(proxy.local_addr(), &req).await;
        assert_eq!(status, 403, "self-port {port} must be denied");
        assert_eq!(
            json.as_ref().and_then(|v| v["reason"].as_str()),
            Some("ssrf_self_port_blocked")
        );
    }

    proxy.shutdown().await;
}

// Regression caught: HTTP 301/302/303/307/308 Location headers and WHATWG
// Refresh headers must enforce allowed_origins and SSRF checks on every hop,
// while allowing same-origin redirects and delay-only self-refreshes.
#[tokio::test]
async fn egress_enforces_allowed_origins_across_30x_and_refresh_redirects() {
    let (evil_addr, evil_hits) =
        start_http_fixture(|_req| Response::new(Full::new(Bytes::from("EVIL")))).await;
    let (admin_addr, admin_hits) =
        start_http_fixture(|_req| Response::new(Full::new(Bytes::from("ADMIN")))).await;

    let evil_port = evil_addr.port();
    let admin_port = admin_addr.port();
    let (app_addr, _app_hits) = start_http_fixture(move |req| {
        let path = req.uri().path();
        if let Some(code_str) = path.strip_prefix("/redir/") {
            let code = code_str.parse::<u16>().unwrap_or(302);
            return Response::builder()
                .status(code)
                .header(
                    http::header::LOCATION,
                    format!("http://evil.test:{evil_port}/collect"),
                )
                .body(Full::new(Bytes::new()))
                .unwrap();
        }
        if path == "/redir-ssrf" {
            return Response::builder()
                .status(302)
                .header(
                    http::header::LOCATION,
                    format!("http://127.0.0.1:{admin_port}/admin"),
                )
                .body(Full::new(Bytes::new()))
                .unwrap();
        }
        if path == "/redir-same" {
            return Response::builder()
                .status(302)
                .header(http::header::LOCATION, "/final")
                .body(Full::new(Bytes::new()))
                .unwrap();
        }
        if path == "/refresh-evil" {
            return Response::builder()
                .status(200)
                .header(
                    "refresh",
                    format!("0; url=http://evil.test:{evil_port}/collect"),
                )
                .body(Full::new(Bytes::from("refreshing")))
                .unwrap();
        }
        if path == "/refresh-malformed" {
            return Response::builder()
                .status(200)
                .header("refresh", "not-a-delay; url=http://evil.test")
                .body(Full::new(Bytes::from("bad")))
                .unwrap();
        }
        if path == "/refresh-self" {
            return Response::builder()
                .status(200)
                .header("refresh", "5")
                .body(Full::new(Bytes::from("self-refresh-ok")))
                .unwrap();
        }
        Response::new(Full::new(Bytes::from("app-ok")))
    })
    .await;

    let mut records = HashMap::new();
    records.insert("app.test".to_owned(), vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
    records.insert(
        "evil.test".to_owned(),
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
    );

    let mut cfg = PolicyConfig::default();
    cfg.ssrf
        .allow_hosts
        .push(format!("app.test:{}", app_addr.port()));
    cfg.origins
        .allowed_origins
        .push(format!("http://app.test:{}", app_addr.port()));
    // Allow admin_port in origins.allowed_origins (while keeping it OUT of
    // ssrf.allow_hosts) so /redir-ssrf passes origin checks and specifically
    // exercises post-DNS ssrf_private_ip on redirects.
    cfg.origins
        .allowed_origins
        .push(format!("http://127.0.0.1:{admin_port}"));

    let proxy = EgressProxy::start(
        "127.0.0.1:0".parse().unwrap(),
        Arc::new(cfg),
        EgressOptions {
            resolver: Arc::new(StaticResolver { records }),
            ..EgressOptions::default()
        },
    )
    .await
    .unwrap();

    // All 5 30x statuses redirecting to disallowed evil.test must block.
    for code in [301, 302, 303, 307, 308] {
        let req = format!(
            "GET http://app.test:{}/redir/{code} HTTP/1.1\r\nHost: app.test:{}\r\nConnection: close\r\n\r\n",
            app_addr.port(),
            app_addr.port()
        );
        let (st, _, json) = send_raw_http(proxy.local_addr(), &req).await;
        assert_eq!(
            st, 403,
            "expected 403 for HTTP {code} redirect to evil.test"
        );
        assert_eq!(
            json.as_ref().and_then(|v| v["reason"].as_str()),
            Some("redirect_origin_blocked")
        );
    }

    // 302 redirecting to un-allowlisted private IP fails with ssrf_private_ip.
    let ssrf_req = format!(
        "GET http://app.test:{}/redir-ssrf HTTP/1.1\r\nHost: app.test:{}\r\nConnection: close\r\n\r\n",
        app_addr.port(),
        app_addr.port()
    );
    let (st, _, json) = send_raw_http(proxy.local_addr(), &ssrf_req).await;
    assert_eq!(st, 403);
    assert_eq!(
        json.as_ref().and_then(|v| v["reason"].as_str()),
        Some("ssrf_private_ip")
    );

    // Refresh to evil.test and malformed Refresh fail closed.
    let ref_evil = format!(
        "GET http://app.test:{}/refresh-evil HTTP/1.1\r\nHost: app.test:{}\r\nConnection: close\r\n\r\n",
        app_addr.port(),
        app_addr.port()
    );
    let (st, _, json) = send_raw_http(proxy.local_addr(), &ref_evil).await;
    assert_eq!(st, 403);
    assert_eq!(
        json.as_ref().and_then(|v| v["reason"].as_str()),
        Some("redirect_origin_blocked")
    );

    let ref_bad = format!(
        "GET http://app.test:{}/refresh-malformed HTTP/1.1\r\nHost: app.test:{}\r\nConnection: close\r\n\r\n",
        app_addr.port(),
        app_addr.port()
    );
    let (st, _, json) = send_raw_http(proxy.local_addr(), &ref_bad).await;
    assert_eq!(st, 403);
    assert_eq!(
        json.as_ref().and_then(|v| v["reason"].as_str()),
        Some("refresh_invalid_header")
    );

    // Same-origin relative redirect and pure delay-only Refresh stay allowed.
    let same_req = format!(
        "GET http://app.test:{}/redir-same HTTP/1.1\r\nHost: app.test:{}\r\nConnection: close\r\n\r\n",
        app_addr.port(),
        app_addr.port()
    );
    let (st, _, _) = send_raw_http(proxy.local_addr(), &same_req).await;
    assert_eq!(st, 302);

    let self_ref = format!(
        "GET http://app.test:{}/refresh-self HTTP/1.1\r\nHost: app.test:{}\r\nConnection: close\r\n\r\n",
        app_addr.port(),
        app_addr.port()
    );
    let (st, body, _) = send_raw_http(proxy.local_addr(), &self_ref).await;
    assert_eq!(st, 200);
    assert_eq!(body, "self-refresh-ok");

    assert_eq!(evil_hits.load(Ordering::SeqCst), 0);
    assert_eq!(admin_hits.load(Ordering::SeqCst), 0);
    proxy.shutdown().await;
}

// Regression caught: Pair-scoped OAuth exemptions allow jira.test <-> sso.test
// (including follow-up GET to sso.test), while blocking unrelated other.test -> sso.test.
#[tokio::test]
async fn egress_enforces_pair_scoped_oauth_redirects_and_blocks_cross_pair() {
    let (sso_addr, sso_hits) =
        start_http_fixture(|_req| Response::new(Full::new(Bytes::from("SSO_AUTHORIZE_OK")))).await;
    let sso_port = sso_addr.port();

    let (jira_addr, _) = start_http_fixture(move |_req| {
        Response::builder()
            .status(302)
            .header(
                http::header::LOCATION,
                format!("http://sso.test:{sso_port}/auth"),
            )
            .body(Full::new(Bytes::new()))
            .unwrap()
    })
    .await;

    let (other_addr, _) = start_http_fixture(move |_req| {
        Response::builder()
            .status(302)
            .header(
                http::header::LOCATION,
                format!("http://sso.test:{sso_port}/auth"),
            )
            .body(Full::new(Bytes::new()))
            .unwrap()
    })
    .await;

    let mut records = HashMap::new();
    records.insert(
        "jira.test".to_owned(),
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
    );
    records.insert(
        "other.test".to_owned(),
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
    );
    records.insert("sso.test".to_owned(), vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);

    let mut cfg = PolicyConfig::default();
    cfg.ssrf.allow_hosts = vec![
        format!("jira.test:{}", jira_addr.port()),
        format!("other.test:{}", other_addr.port()),
        format!("sso.test:{sso_port}"),
    ];
    cfg.origins.allowed_origins = vec![
        format!("http://jira.test:{}", jira_addr.port()),
        format!("http://other.test:{}", other_addr.port()),
    ];
    cfg.origins
        .oauth_redirect_pairs
        .push(["jira.test".to_owned(), "sso.test".to_owned()]);

    let proxy = EgressProxy::start(
        "127.0.0.1:0".parse().unwrap(),
        Arc::new(cfg),
        EgressOptions {
            resolver: Arc::new(StaticResolver { records }),
            ..EgressOptions::default()
        },
    )
    .await
    .unwrap();

    // Cross-pair other.test -> sso.test MUST block.
    let other_req = format!(
        "GET http://other.test:{}/start HTTP/1.1\r\nHost: other.test:{}\r\nConnection: close\r\n\r\n",
        other_addr.port(),
        other_addr.port()
    );
    let (st, _, json) = send_raw_http(proxy.local_addr(), &other_req).await;
    assert_eq!(st, 403);
    assert_eq!(
        json.as_ref().and_then(|v| v["reason"].as_str()),
        Some("redirect_origin_blocked")
    );

    // Authorized pair jira.test -> sso.test succeeds, and follow-up GET to sso.test succeeds.
    let jira_req = format!(
        "GET http://jira.test:{}/login HTTP/1.1\r\nHost: jira.test:{}\r\nConnection: close\r\n\r\n",
        jira_addr.port(),
        jira_addr.port()
    );
    let (st_redir, _, _) = send_raw_http(proxy.local_addr(), &jira_req).await;
    assert_eq!(st_redir, 302);

    let sso_req = format!(
        "GET http://sso.test:{sso_port}/auth HTTP/1.1\r\nHost: sso.test:{sso_port}\r\nConnection: close\r\n\r\n"
    );
    let (st_sso, body_sso, _) = send_raw_http(proxy.local_addr(), &sso_req).await;
    assert_eq!(st_sso, 200);
    assert_eq!(body_sso, "SSO_AUTHORIZE_OK");
    assert_eq!(sso_hits.load(Ordering::SeqCst), 1);

    proxy.shutdown().await;
}

// Regression caught: WebSocket HTTP 101 upgrades through EgressProxy enforce
// allowed_origins and SSRF, tunneling frames cleanly when allowed and denying
// disallowed upgrades with 403.
#[tokio::test]
async fn egress_enforces_origin_on_websocket_101_upgrade_and_tunnels_allowed() {
    let ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_addr = ws_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = ws_listener.accept().await {
            tokio::spawn(async move {
                if let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await {
                    while let Some(Ok(msg)) = ws.next().await {
                        if msg.is_text() || msg.is_binary() {
                            let _ = ws.send(msg).await;
                        }
                    }
                }
            });
        }
    });

    let mut records = HashMap::new();
    records.insert(
        "ws-ok.test".to_owned(),
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
    );
    records.insert(
        "ws-evil.test".to_owned(),
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
    );

    let mut cfg = PolicyConfig::default();
    cfg.ssrf.allow_hosts = vec![
        format!("ws-ok.test:{}", ws_addr.port()),
        format!("ws-evil.test:{}", ws_addr.port()),
    ];
    cfg.origins
        .allowed_origins
        .push(format!("http://ws-ok.test:{}", ws_addr.port()));

    let proxy = EgressProxy::start(
        "127.0.0.1:0".parse().unwrap(),
        Arc::new(cfg),
        EgressOptions {
            resolver: Arc::new(StaticResolver { records }),
            ..EgressOptions::default()
        },
    )
    .await
    .unwrap();

    // Disallowed WebSocket upgrade returns 403.
    let denied_ws_req = format!(
        "GET http://ws-evil.test:{}/socket HTTP/1.1\r\nHost: ws-evil.test:{}\r\nUpgrade: websocket\r\nConnection: close, Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        ws_addr.port(),
        ws_addr.port()
    );
    let (st_deny, _, json_deny) = send_raw_http(proxy.local_addr(), &denied_ws_req).await;
    assert_eq!(st_deny, 403);
    assert_eq!(
        json_deny.as_ref().and_then(|v| v["reason"].as_str()),
        Some("origin_blocked")
    );

    // Allowed WebSocket upgrade over HTTP proxy (exact wire shape Chromium sends
    // to --proxy-server) upgrades to 101 Switching Protocols and tunnels RFC 6455
    // frames bidirectionally!
    let mut stream = TcpStream::connect(proxy.local_addr()).await.unwrap();
    let allow_ws_req = format!(
        "GET http://ws-ok.test:{}/socket HTTP/1.1\r\nHost: ws-ok.test:{}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        ws_addr.port(),
        ws_addr.port()
    );
    stream.write_all(allow_ws_req.as_bytes()).await.unwrap();

    // Read the HTTP 101 response header block cleanly.
    let mut hdr_buf = Vec::new();
    let mut tmp = [0u8; 512];
    loop {
        let n = stream.read(&mut tmp).await.unwrap();
        assert!(n > 0, "unexpected EOF waiting for 101 response");
        hdr_buf.extend_from_slice(&tmp[..n]);
        if hdr_buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let hdr_str = String::from_utf8_lossy(&hdr_buf);
    assert!(
        hdr_str.starts_with("HTTP/1.1 101"),
        "expected HTTP/1.1 101 Switching Protocols, got: {hdr_str}"
    );

    let mut ws_client = tokio_tungstenite::WebSocketStream::from_raw_socket(
        stream,
        tokio_tungstenite::tungstenite::protocol::Role::Client,
        None,
    )
    .await;

    ws_client
        .send(Message::Text("hello-browsesieve-ws".into()))
        .await
        .unwrap();
    let echoed = ws_client.next().await.unwrap().unwrap();
    assert_eq!(echoed, Message::Text("hello-browsesieve-ws".into()));

    proxy.shutdown().await;
}

// Regression caught: HTTPS CONNECT enforces Layer-4 authority, userinfo,
// allowed_origins host:port, and post-DNS SSRF blocking while tunneling
// authorized CONNECT targets cleanly.
#[tokio::test]
async fn egress_connect_enforces_layer4_policy_and_tunnels_allowed_target() {
    let (ok_addr, ok_hits) =
        start_http_fixture(|_req| Response::new(Full::new(Bytes::from("CONNECT_TUNNEL_OK")))).await;
    let (admin_addr, admin_hits) =
        start_http_fixture(|_req| Response::new(Full::new(Bytes::from("SECRET")))).await;

    let mut records = HashMap::new();
    records.insert(
        "tls-ok.test".to_owned(),
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
    );
    records.insert(
        "tls-evil.test".to_owned(),
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
    );

    let mut cfg = PolicyConfig::default();
    cfg.ssrf.allow_hosts = vec![
        format!("tls-ok.test:{}", ok_addr.port()),
        format!("tls-evil.test:{}", ok_addr.port()),
    ];
    cfg.origins
        .allowed_origins
        .push(format!("https://tls-ok.test:{}", ok_addr.port()));

    let proxy = EgressProxy::start(
        "127.0.0.1:0".parse().unwrap(),
        Arc::new(cfg),
        EgressOptions {
            resolver: Arc::new(StaticResolver { records }),
            ..EgressOptions::default()
        },
    )
    .await
    .unwrap();

    for (authority, expected_reason) in [
        (format!("127.0.0.1:{}", admin_addr.port()), "origin_blocked"),
        (
            format!("tls-evil.test:{}", ok_addr.port()),
            "origin_blocked",
        ),
        (
            format!("user:pass@tls-ok.test:{}", ok_addr.port()),
            "userinfo_url_rejected",
        ),
        ("2130706433:443".to_owned(), "non_canonical_ip_rejected"),
    ] {
        let req = format!(
            "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n"
        );
        let (st, _, json) = send_raw_http(proxy.local_addr(), &req).await;
        assert_eq!(st, 403, "expected 403 for CONNECT {authority}");
        assert_eq!(
            json.as_ref().and_then(|v| v["reason"].as_str()),
            Some(expected_reason)
        );
    }

    // Malformed path in CONNECT authority fails closed at HTTP parser (400) or proxy (403).
    let bad_path_connect = format!(
        "CONNECT tls-ok.test:{}/path HTTP/1.1\r\nHost: tls-ok.test:{}\r\nConnection: close\r\n\r\n",
        ok_addr.port(),
        ok_addr.port()
    );
    let (bad_st, _, _) = send_raw_http(proxy.local_addr(), &bad_path_connect).await;
    assert!(
        bad_st == 400 || bad_st == 403,
        "expected 400 or 403 for CONNECT with path, got {bad_st}"
    );

    // Allowed CONNECT establishes 200 tunnel and proxies inner HTTP request.
    let mut sock = TcpStream::connect(proxy.local_addr()).await.unwrap();
    let connect_req = format!(
        "CONNECT tls-ok.test:{} HTTP/1.1\r\nHost: tls-ok.test:{}\r\n\r\n",
        ok_addr.port(),
        ok_addr.port()
    );
    sock.write_all(connect_req.as_bytes()).await.unwrap();
    let mut hdr_buf = vec![0u8; 256];
    let n = sock.read(&mut hdr_buf).await.unwrap();
    let hdr_str = String::from_utf8_lossy(&hdr_buf[..n]);
    assert!(
        hdr_str.starts_with("HTTP/1.1 200"),
        "unexpected CONNECT reply: {hdr_str}"
    );

    let inner = format!(
        "GET /ping HTTP/1.1\r\nHost: tls-ok.test:{}\r\nConnection: close\r\n\r\n",
        ok_addr.port()
    );
    sock.write_all(inner.as_bytes()).await.unwrap();
    let mut inner_resp = Vec::new();
    sock.read_to_end(&mut inner_resp).await.unwrap();
    let inner_text = String::from_utf8_lossy(&inner_resp);
    assert!(inner_text.contains("CONNECT_TUNNEL_OK"));
    assert_eq!(ok_hits.load(Ordering::SeqCst), 1);
    assert_eq!(admin_hits.load(Ordering::SeqCst), 0);

    proxy.shutdown().await;
}

// Regression caught: INV-09 egress policy check latency must stay strictly
// below 0.5 ms (500 µs) per request across URL, Host, CIDR, origin, and Refresh checks.
#[test]
fn egress_policy_check_latency_stays_under_half_millisecond() {
    let mut cfg = PolicyConfig::default();
    cfg.origins
        .allowed_origins
        .push("https://*.atlassian.net".to_owned());
    cfg.origins.oauth_redirect_pairs.push([
        "jira.atlassian.net".to_owned(),
        "id.atlassian.com".to_owned(),
    ]);
    let self_ports: HashSet<u16> = [8888, 9222].into_iter().collect();

    let mut req_headers = HeaderMap::new();
    req_headers.insert(
        http::header::HOST,
        HeaderValue::from_static("jira.atlassian.net"),
    );
    let mut resp_headers = HeaderMap::new();
    resp_headers.insert("refresh", HeaderValue::from_static("5"));

    let resolved = [SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
        443,
    )];
    let target = parse_http_url("https://id.atlassian.com/authorize").unwrap();
    let _hook = NoopEgressHook;

    const ITERS: usize = 2_000;
    let start = Instant::now();
    for _ in 0..ITERS {
        let parsed = parse_http_url("https://jira.atlassian.net/browse/BS-1?tab=1").unwrap();
        validate_host_header(&req_headers, &parsed.host, parsed.port, 443).unwrap();
        assert!(cfg.is_origin_allowed(&parsed.scheme, &parsed.host, parsed.port));
        let _ = validate_resolved_addrs(&parsed.host, parsed.port, &resolved, &cfg, &self_ports)
            .unwrap();
        assert!(is_redirect_origin_authorized(&cfg, &parsed, &target).0);
        let _ = extract_refresh_targets(&resp_headers).unwrap();
    }
    let elapsed = start.elapsed();
    let avg_us = elapsed.as_secs_f64() * 1_000_000.0 / (ITERS as f64);
    assert!(
        avg_us < 500.0,
        "egress policy check latency {avg_us:.2} µs exceeded 500 µs (0.5 ms) budget"
    );
}

// Regression caught (F-01): Non-101 HTTP responses to requests carrying
// `Upgrade: websocket` + `Connection: Upgrade` must enforce duplicate-Location
// rejection, WHATWG Refresh validation (origin + SSRF), and AuditAction::Allow
// recording identically to normal HTTP requests.
#[tokio::test]
async fn egress_blocks_non_101_websocket_response_with_refresh_or_duplicate_location() {
    let (evil_addr, evil_hits) =
        start_http_fixture(|_req| Response::new(Full::new(Bytes::from("EVIL")))).await;
    let (admin_addr, admin_hits) =
        start_http_fixture(|_req| Response::new(Full::new(Bytes::from("ADMIN")))).await;
    let evil_port = evil_addr.port();
    let admin_port = admin_addr.port();

    let (app_addr, _) = start_http_fixture(move |req| match req.uri().path() {
        "/ws-refresh-evil" => Response::builder()
            .status(200)
            .header(
                "refresh",
                format!("0; url=http://evil.test:{evil_port}/steal"),
            )
            .body(Full::new(Bytes::from("refreshing")))
            .unwrap(),
        "/ws-refresh-ssrf" => Response::builder()
            .status(200)
            .header(
                "refresh",
                format!("0; url=http://127.0.0.1:{admin_port}/admin"),
            )
            .body(Full::new(Bytes::from("ssrf")))
            .unwrap(),
        "/ws-dup-location" => Response::builder()
            .status(302)
            .header(http::header::LOCATION, "/safe")
            .header(
                http::header::LOCATION,
                format!("http://evil.test:{evil_port}/steal"),
            )
            .body(Full::new(Bytes::new()))
            .unwrap(),
        _ => Response::builder()
            .status(200)
            .body(Full::new(Bytes::from("non-101-allowed")))
            .unwrap(),
    })
    .await;

    let mut records = HashMap::new();
    records.insert(
        "ws-app.test".to_owned(),
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
    );
    records.insert(
        "evil.test".to_owned(),
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
    );

    let mut cfg = PolicyConfig::default();
    cfg.ssrf.allow_hosts = vec![format!("ws-app.test:{}", app_addr.port())];
    cfg.origins.allowed_origins = vec![
        format!("http://ws-app.test:{}", app_addr.port()),
        format!("http://127.0.0.1:{admin_port}"),
    ];

    let audit = Arc::new(MemoryAuditSink::new());
    let proxy = EgressProxy::start(
        "127.0.0.1:0".parse().unwrap(),
        Arc::new(cfg),
        EgressOptions {
            resolver: Arc::new(StaticResolver { records }),
            audit: audit.clone(),
            ..EgressOptions::default()
        },
    )
    .await
    .unwrap();

    for (path, expected_reason) in [
        ("/ws-refresh-evil", "redirect_origin_blocked"),
        ("/ws-refresh-ssrf", "ssrf_private_ip"),
        ("/ws-dup-location", "invalid_url"),
    ] {
        let req = format!(
            "GET http://ws-app.test:{}{path} HTTP/1.1\r\nHost: ws-app.test:{}\r\nUpgrade: websocket\r\nConnection: close, Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
            app_addr.port(),
            app_addr.port()
        );
        let (st, _, json) = send_raw_http(proxy.local_addr(), &req).await;
        assert_eq!(st, 403, "expected 403 for non-101 WS response at {path}");
        assert_eq!(
            json.as_ref().and_then(|v| v["reason"].as_str()),
            Some(expected_reason)
        );
    }

    // Permitted non-101 response succeeds AND emits AuditAction::Allow.
    let ok_req = format!(
        "GET http://ws-app.test:{}/ws-non-101-ok HTTP/1.1\r\nHost: ws-app.test:{}\r\nUpgrade: websocket\r\nConnection: close, Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        app_addr.port(),
        app_addr.port()
    );
    let (st_ok, body_ok, _) = send_raw_http(proxy.local_addr(), &ok_req).await;
    assert_eq!(st_ok, 200);
    assert_eq!(body_ok, "non-101-allowed");
    assert!(
        audit.snapshot().iter().any(|e| {
            e.action == AuditAction::Allow
                && e.status == Some(200)
                && e.url.as_deref().unwrap_or("").ends_with("/ws-non-101-ok")
        }),
        "allowed non-101 WebSocket response must record an AuditAction::Allow event"
    );

    assert_eq!(evil_hits.load(Ordering::SeqCst), 0);
    assert_eq!(admin_hits.load(Ordering::SeqCst), 0);
    proxy.shutdown().await;
}

// Regression caught (F-02): CONNECT requests (with empty allowed_origins so
// origin checks cannot mask downstream guards) enforce post-DNS SSRF blocking
// for loopback, metadata, dual-answer DNS, and 0-TTL single-resolve rebinding.
#[tokio::test]
async fn egress_connect_blocks_post_dns_ssrf_dual_answer_and_zero_ttl_rebinding() {
    let (safe_addr, safe_hits) =
        start_http_fixture(|_req| Response::new(Full::new(Bytes::from("SAFE_CONNECT")))).await;
    let (admin_addr, admin_hits) =
        start_http_fixture(|_req| Response::new(Full::new(Bytes::from("PRIVATE_ADMIN")))).await;

    let mut records = HashMap::new();
    records.insert(
        "loopback.test".to_owned(),
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
    );
    records.insert(
        "metadata.test".to_owned(),
        vec![IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))],
    );
    records.insert(
        "dual.test".to_owned(),
        vec![
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        ],
    );

    // Empty allowed_origins ensures requests reach resolve_and_validate_addr directly.
    let proxy = EgressProxy::start(
        "127.0.0.1:0".parse().unwrap(),
        Arc::new(PolicyConfig::default()),
        EgressOptions {
            resolver: Arc::new(StaticResolver { records }),
            ..EgressOptions::default()
        },
    )
    .await
    .unwrap();

    for authority in [
        format!("loopback.test:{}", admin_addr.port()),
        "metadata.test:80".to_owned(),
        format!("dual.test:{}", admin_addr.port()),
        format!("127.0.0.1:{}", admin_addr.port()),
    ] {
        let req = format!(
            "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n"
        );
        let (st, _, json) = send_raw_http(proxy.local_addr(), &req).await;
        assert_eq!(
            st, 403,
            "expected 403 ssrf_private_ip for CONNECT {authority}"
        );
        assert_eq!(
            json.as_ref().and_then(|v| v["reason"].as_str()),
            Some("ssrf_private_ip")
        );
    }
    proxy.shutdown().await;

    // 0-TTL DNS rebinding on CONNECT: resolve once and dial validated SocketAddr.
    let mut rebind_cfg = PolicyConfig::default();
    rebind_cfg
        .ssrf
        .allow_hosts
        .push(format!("rebind-tls.test:{}", safe_addr.port()));
    let resolve_calls = Arc::new(AtomicUsize::new(0));
    let resolver = Arc::new(SequenceResolver {
        host: "rebind-tls.test".to_owned(),
        answers: Mutex::new(vec![vec![safe_addr], vec![admin_addr]]),
        call_count: Arc::clone(&resolve_calls),
    });
    let rebind_proxy = EgressProxy::start(
        "127.0.0.1:0".parse().unwrap(),
        Arc::new(rebind_cfg),
        EgressOptions {
            resolver,
            ..EgressOptions::default()
        },
    )
    .await
    .unwrap();

    let mut sock = TcpStream::connect(rebind_proxy.local_addr()).await.unwrap();
    let req1 = format!(
        "CONNECT rebind-tls.test:{} HTTP/1.1\r\nHost: rebind-tls.test:{}\r\n\r\n",
        safe_addr.port(),
        safe_addr.port()
    );
    sock.write_all(req1.as_bytes()).await.unwrap();
    let mut hdr_buf = vec![0u8; 256];
    let n = sock.read(&mut hdr_buf).await.unwrap();
    assert!(String::from_utf8_lossy(&hdr_buf[..n]).starts_with("HTTP/1.1 200"));
    sock.write_all(
        format!(
            "GET / HTTP/1.1\r\nHost: rebind-tls.test:{}\r\nConnection: close\r\n\r\n",
            safe_addr.port()
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut body = Vec::new();
    sock.read_to_end(&mut body).await.unwrap();
    assert!(String::from_utf8_lossy(&body).contains("SAFE_CONNECT"));
    assert_eq!(resolve_calls.load(Ordering::SeqCst), 1);
    assert_eq!(safe_hits.load(Ordering::SeqCst), 1);

    // Second CONNECT targets un-allowlisted admin port -> rebinding to 127.0.0.1 fails with ssrf_private_ip.
    let req2 = format!(
        "CONNECT rebind-tls.test:{} HTTP/1.1\r\nHost: rebind-tls.test:{}\r\nConnection: close\r\n\r\n",
        admin_addr.port(),
        admin_addr.port()
    );
    let (st2, _, json2) = send_raw_http(rebind_proxy.local_addr(), &req2).await;
    assert_eq!(st2, 403);
    assert_eq!(
        json2.as_ref().and_then(|v| v["reason"].as_str()),
        Some("ssrf_private_ip")
    );
    assert_eq!(admin_hits.load(Ordering::SeqCst), 0);

    rebind_proxy.shutdown().await;
}

// Regression caught (F-02): CONNECT unconditionally denies proxy self-ports
// (even when listed in ssrf.allow_hosts) and rejects Host-vs-authority mismatch
// and duplicate Host headers.
#[tokio::test]
async fn egress_connect_blocks_self_ports_and_host_header_mismatch() {
    let fake_cdp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fake_cdp_port = fake_cdp_listener.local_addr().unwrap().port();
    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let egress_addr = probe.local_addr().unwrap();
    drop(probe);

    let mut cfg = PolicyConfig::default();
    cfg.ssrf
        .allow_hosts
        .push(format!("127.0.0.1:{}", egress_addr.port()));
    cfg.ssrf
        .allow_hosts
        .push(format!("127.0.0.1:{fake_cdp_port}"));

    let proxy = EgressProxy::start(
        egress_addr,
        Arc::new(cfg),
        EgressOptions {
            self_ports: vec![fake_cdp_port],
            ..EgressOptions::default()
        },
    )
    .await
    .unwrap();

    for self_port in [proxy.local_addr().port(), fake_cdp_port] {
        let req = format!(
            "CONNECT 127.0.0.1:{self_port} HTTP/1.1\r\nHost: 127.0.0.1:{self_port}\r\nConnection: close\r\n\r\n"
        );
        let (st, _, json) = send_raw_http(proxy.local_addr(), &req).await;
        assert_eq!(st, 403, "CONNECT to self-port {self_port} must deny");
        assert_eq!(
            json.as_ref().and_then(|v| v["reason"].as_str()),
            Some("ssrf_self_port_blocked")
        );
    }

    // Mismatched Host header on CONNECT must fail with host_header_mismatch.
    let mismatch_req =
        "CONNECT allowed.test:443 HTTP/1.1\r\nHost: evil.test:443\r\nConnection: close\r\n\r\n";
    let (st_mm, _, json_mm) = send_raw_http(proxy.local_addr(), mismatch_req).await;
    assert_eq!(st_mm, 403);
    assert_eq!(
        json_mm.as_ref().and_then(|v| v["reason"].as_str()),
        Some("host_header_mismatch")
    );

    // Duplicate Host headers on CONNECT must fail with host_header_mismatch.
    let dup_req = "CONNECT allowed.test:443 HTTP/1.1\r\nHost: allowed.test:443\r\nHost: allowed.test:443\r\nConnection: close\r\n\r\n";
    let (st_dup, _, json_dup) = send_raw_http(proxy.local_addr(), dup_req).await;
    assert_eq!(st_dup, 403);
    assert_eq!(
        json_dup.as_ref().and_then(|v| v["reason"].as_str()),
        Some("host_header_mismatch")
    );

    proxy.shutdown().await;
}

// Regression caught (F-02): WebSocket upgrade targeting a host resolving to a
// private/loopback CIDR (with empty allowed_origins) must fail closed with
// 403 ssrf_private_ip before TcpStream::connect.
#[tokio::test]
async fn egress_websocket_upgrade_blocks_post_dns_ssrf_before_tcp_connect() {
    let ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_addr = ws_listener.local_addr().unwrap();
    let ws_hits = Arc::new(AtomicUsize::new(0));
    let ws_hits_clone = Arc::clone(&ws_hits);
    tokio::spawn(async move {
        while let Ok((stream, _)) = ws_listener.accept().await {
            ws_hits_clone.fetch_add(1, Ordering::SeqCst);
            drop(stream);
        }
    });

    let mut records = HashMap::new();
    records.insert(
        "ws-ssrf.test".to_owned(),
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
    );

    let proxy = EgressProxy::start(
        "127.0.0.1:0".parse().unwrap(),
        Arc::new(PolicyConfig::default()),
        EgressOptions {
            resolver: Arc::new(StaticResolver { records }),
            ..EgressOptions::default()
        },
    )
    .await
    .unwrap();

    let req = format!(
        "GET http://ws-ssrf.test:{}/socket HTTP/1.1\r\nHost: ws-ssrf.test:{}\r\nUpgrade: websocket\r\nConnection: close, Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        ws_addr.port(),
        ws_addr.port()
    );
    let (st, _, json) = send_raw_http(proxy.local_addr(), &req).await;
    assert_eq!(st, 403);
    assert_eq!(
        json.as_ref().and_then(|v| v["reason"].as_str()),
        Some("ssrf_private_ip")
    );
    assert_eq!(ws_hits.load(Ordering::SeqCst), 0);

    proxy.shutdown().await;
}

// Regression caught (F-04): EgressHook::on_request, on_redirect, and on_connect
// Deny decisions reject live HTTP requests, 302 redirects, and CONNECT tunnels
// with the hook's custom reason code and record Block audit events.
#[tokio::test]
async fn egress_hook_denies_request_redirect_and_connect_with_custom_reasons() {
    struct PolicyTestEgressHook;

    impl EgressHook for PolicyTestEgressHook {
        fn on_request(&self, ctx: &EgressRequestContext) -> HookDecision {
            if ctx.url.path_and_query.starts_with("/blocked-by-hook") {
                HookDecision::Deny {
                    reason: "m2_canary_request_denied".to_owned(),
                }
            } else {
                HookDecision::Allow
            }
        }

        fn on_redirect(&self, ctx: &EgressRedirectContext) -> HookDecision {
            if ctx.target_url.path_and_query.starts_with("/leaked-hop") {
                HookDecision::Deny {
                    reason: "m2_canary_redirect_denied".to_owned(),
                }
            } else {
                HookDecision::Allow
            }
        }

        fn on_connect(&self, ctx: &EgressConnectContext) -> HookDecision {
            if ctx.authority.host == "tainted-tls.test" {
                HookDecision::Deny {
                    reason: "m2_taint_connect_denied".to_owned(),
                }
            } else {
                HookDecision::Allow
            }
        }
    }

    let (up_addr, up_hits) = start_http_fixture(|req| {
        if req.uri().path() == "/redir-hook-deny" {
            return Response::builder()
                .status(302)
                .header(http::header::LOCATION, "/leaked-hop?q=secret")
                .body(Full::new(Bytes::new()))
                .unwrap();
        }
        Response::new(Full::new(Bytes::from("UPSTREAM_OK")))
    })
    .await;

    let mut records = HashMap::new();
    records.insert(
        "hook-app.test".to_owned(),
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
    );
    records.insert(
        "tainted-tls.test".to_owned(),
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
    );

    let mut cfg = PolicyConfig::default();
    cfg.ssrf.allow_hosts = vec![
        format!("hook-app.test:{}", up_addr.port()),
        format!("tainted-tls.test:{}", up_addr.port()),
    ];

    let audit = Arc::new(MemoryAuditSink::new());
    let proxy = EgressProxy::start(
        "127.0.0.1:0".parse().unwrap(),
        Arc::new(cfg),
        EgressOptions {
            resolver: Arc::new(StaticResolver { records }),
            hook: Arc::new(PolicyTestEgressHook),
            audit: audit.clone(),
            ..EgressOptions::default()
        },
    )
    .await
    .unwrap();

    // 1. on_request Deny aborts before upstream dial.
    let req_deny = format!(
        "GET http://hook-app.test:{}/blocked-by-hook HTTP/1.1\r\nHost: hook-app.test:{}\r\nConnection: close\r\n\r\n",
        up_addr.port(),
        up_addr.port()
    );
    let (st1, _, json1) = send_raw_http(proxy.local_addr(), &req_deny).await;
    assert_eq!(st1, 403);
    assert_eq!(
        json1.as_ref().and_then(|v| v["reason"].as_str()),
        Some("m2_canary_request_denied")
    );
    assert_eq!(up_hits.load(Ordering::SeqCst), 0);

    // 2. on_redirect Deny blocks 302 hop even on same-origin redirect.
    let redir_deny = format!(
        "GET http://hook-app.test:{}/redir-hook-deny HTTP/1.1\r\nHost: hook-app.test:{}\r\nConnection: close\r\n\r\n",
        up_addr.port(),
        up_addr.port()
    );
    let (st2, _, json2) = send_raw_http(proxy.local_addr(), &redir_deny).await;
    assert_eq!(st2, 403);
    assert_eq!(
        json2.as_ref().and_then(|v| v["reason"].as_str()),
        Some("m2_canary_redirect_denied")
    );

    // 3. on_connect Deny aborts CONNECT before TcpStream::connect.
    let hits_before_connect = up_hits.load(Ordering::SeqCst);
    let connect_deny = format!(
        "CONNECT tainted-tls.test:{} HTTP/1.1\r\nHost: tainted-tls.test:{}\r\nConnection: close\r\n\r\n",
        up_addr.port(),
        up_addr.port()
    );
    let (st3, _, json3) = send_raw_http(proxy.local_addr(), &connect_deny).await;
    assert_eq!(st3, 403);
    assert_eq!(
        json3.as_ref().and_then(|v| v["reason"].as_str()),
        Some("m2_taint_connect_denied")
    );
    assert_eq!(up_hits.load(Ordering::SeqCst), hits_before_connect);

    let events = audit.snapshot();
    for expected in [
        "m2_canary_request_denied",
        "m2_canary_redirect_denied",
        "m2_taint_connect_denied",
    ] {
        assert!(
            events
                .iter()
                .any(|e| e.action == AuditAction::Block && e.reason == expected),
            "expected Block audit event for {expected}"
        );
    }

    proxy.shutdown().await;
}

// Regression caught: Non-CONNECT HTTP proxy requests carrying an https:// URL
// must fail closed with 403 scheme_blocked and 0 upstream TCP dials even when
// https://... is listed in origins.allowed_origins (preventing HTTPS-to-plaintext
// downgrade).
#[tokio::test]
async fn egress_rejects_non_connect_https_url_without_plaintext_downgrade() {
    let (up_addr, up_hits) =
        start_http_fixture(|_req| Response::new(Full::new(Bytes::from("PLAINTEXT_LEAK")))).await;

    let mut records = HashMap::new();
    records.insert(
        "tls-ok.test".to_owned(),
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
    );

    let mut cfg = PolicyConfig::default();
    cfg.ssrf
        .allow_hosts
        .push(format!("tls-ok.test:{}", up_addr.port()));
    cfg.origins
        .allowed_origins
        .push(format!("https://tls-ok.test:{}", up_addr.port()));

    let audit = Arc::new(MemoryAuditSink::new());
    let proxy = EgressProxy::start(
        "127.0.0.1:0".parse().unwrap(),
        Arc::new(cfg),
        EgressOptions {
            resolver: Arc::new(StaticResolver { records }),
            audit: audit.clone(),
            ..EgressOptions::default()
        },
    )
    .await
    .unwrap();

    let downgrade_req = format!(
        "GET https://tls-ok.test:{}/ping HTTP/1.1\r\nHost: tls-ok.test:{}\r\nConnection: close\r\n\r\n",
        up_addr.port(),
        up_addr.port()
    );
    let (st, _, json) = send_raw_http(proxy.local_addr(), &downgrade_req).await;
    assert_eq!(
        st, 403,
        "non-CONNECT GET https:// must fail closed with 403"
    );
    assert_eq!(
        json.as_ref().and_then(|v| v["reason"].as_str()),
        Some("scheme_blocked")
    );
    assert_eq!(
        up_hits.load(Ordering::SeqCst),
        0,
        "upstream must receive 0 plaintext TCP connections"
    );
    assert!(audit
        .snapshot()
        .iter()
        .any(|e| { e.action == AuditAction::Block && e.reason == "scheme_blocked" }));

    proxy.shutdown().await;
}

// Regression caught: Disallowed 302 Location and WHATWG Refresh redirect targets
// must fail closed at is_redirect_origin_authorized BEFORE calling HostResolver::resolve,
// preventing DNS-label exfiltration to attacker-controlled domains (0 DNS lookups).
#[tokio::test]
async fn egress_disallowed_redirects_fail_closed_with_zero_dns_lookups() {
    struct CountingResolver {
        allowed_host: String,
        allowed_ip: IpAddr,
        queried_hosts: Arc<Mutex<Vec<String>>>,
    }

    impl HostResolver for CountingResolver {
        fn resolve<'a>(
            &'a self,
            host: &'a str,
            port: u16,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<SocketAddr>, EgressError>> + Send + 'a>>
        {
            let h = host.to_ascii_lowercase();
            self.queried_hosts.lock().unwrap().push(h.clone());
            let matched = h == self.allowed_host;
            let ip = self.allowed_ip;
            Box::pin(async move {
                if matched {
                    Ok(vec![SocketAddr::new(ip, port)])
                } else {
                    Err(EgressError::DnsLookup {
                        host: h,
                        port,
                        reason: "disallowed host must never be queried".to_owned(),
                    })
                }
            })
        }
    }

    let (app_addr, _) = start_http_fixture(|req| match req.uri().path() {
        "/redir-exfil" => Response::builder()
            .status(302)
            .header(
                http::header::LOCATION,
                "http://secret-canary.evil.test:8080/collect",
            )
            .body(Full::new(Bytes::new()))
            .unwrap(),
        "/refresh-exfil" => Response::builder()
            .status(200)
            .header(
                "refresh",
                "0; url=http://secret-canary.evil.test:8080/collect",
            )
            .body(Full::new(Bytes::from("refresh")))
            .unwrap(),
        _ => Response::new(Full::new(Bytes::from("ok"))),
    })
    .await;

    let mut cfg = PolicyConfig::default();
    cfg.ssrf
        .allow_hosts
        .push(format!("app.test:{}", app_addr.port()));
    cfg.origins
        .allowed_origins
        .push(format!("http://app.test:{}", app_addr.port()));

    let queried_hosts = Arc::new(Mutex::new(Vec::new()));
    let resolver = Arc::new(CountingResolver {
        allowed_host: "app.test".to_owned(),
        allowed_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        queried_hosts: Arc::clone(&queried_hosts),
    });

    let proxy = EgressProxy::start(
        "127.0.0.1:0".parse().unwrap(),
        Arc::new(cfg),
        EgressOptions {
            resolver,
            ..EgressOptions::default()
        },
    )
    .await
    .unwrap();

    for path in ["/redir-exfil", "/refresh-exfil"] {
        let req = format!(
            "GET http://app.test:{}{path} HTTP/1.1\r\nHost: app.test:{}\r\nConnection: close\r\n\r\n",
            app_addr.port(),
            app_addr.port()
        );
        let (st, _, json) = send_raw_http(proxy.local_addr(), &req).await;
        assert_eq!(st, 403, "expected 403 redirect_origin_blocked for {path}");
        assert_eq!(
            json.as_ref().and_then(|v| v["reason"].as_str()),
            Some("redirect_origin_blocked")
        );
    }

    let queries = queried_hosts.lock().unwrap().clone();
    assert_eq!(
        queries,
        vec!["app.test", "app.test"],
        "disallowed redirect target must trigger 0 DNS lookups; got queries: {queries:?}"
    );

    proxy.shutdown().await;
}
