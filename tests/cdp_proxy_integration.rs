#![forbid(unsafe_code)]
//! Live loopback integration tests for `browsesieve::cdp_proxy` and the
//! `browsesieve` CLI binary covering `/json/*` discovery rewriting, split-packet
//! `PrefixedStream` routing, flattened `Target` session multiplexing with zero
//! `Fetch.enable` injection, escape-method + `Target.sendMessageToTarget`
//! gating, malformed JSON/binary frame fail-closed behavior, and CLI startup
//! fail-closed exit.

use std::net::SocketAddr;
use std::process::Command;
use std::sync::{Arc, Mutex};

use browsesieve::cdp_proxy::CdpCommandContext;
use browsesieve::{
    AuditAction, CdpHook, CdpProxy, HookDecision, MemoryAuditSink, NoopCdpHook, PolicyConfig,
    UpstreamCdp,
};
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use http::{Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::Message;

/// Minimal mock Chromium DevTools server handling both HTTP `/json/*` and
/// WebSocket `/devtools/browser/mock` on one loopback port while recording
/// every CDP method received from the proxy.
async fn start_mock_chromium_cdp() -> (SocketAddr, Arc<Mutex<Vec<Value>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let recorded_clone = Arc::clone(&recorded);

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let rec = Arc::clone(&recorded_clone);
            tokio::spawn(async move {
                let mut peek_buf = vec![0u8; 2048];
                let Ok(n) = stream.peek(&mut peek_buf).await else {
                    return;
                };
                let head = String::from_utf8_lossy(&peek_buf[..n]);
                let is_ws = head.to_ascii_lowercase().contains("upgrade: websocket");

                if is_ws {
                    let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else {
                        return;
                    };
                    while let Some(Ok(msg)) = ws.next().await {
                        if let Message::Text(text) = msg {
                            let val: Value = serde_json::from_str(&text)
                                .unwrap_or_else(|_| json!({"raw": text.as_str()}));
                            rec.lock().unwrap().push(val.clone());

                            let id = val.get("id").cloned().unwrap_or(Value::Null);
                            let method = val
                                .get("method")
                                .and_then(Value::as_str)
                                .unwrap_or("unknown");
                            let mut reply = serde_json::Map::new();
                            reply.insert("id".to_owned(), id);
                            if let Some(sid) = val.get("sessionId") {
                                reply.insert("sessionId".to_owned(), sid.clone());
                            }
                            reply.insert("result".to_owned(), json!({ "echoedMethod": method }));
                            let _ = ws
                                .send(Message::Text(Value::Object(reply).to_string().into()))
                                .await;
                        }
                    }
                } else {
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |req: Request<Incoming>| async move {
                        let path = req.uri().path();
                        let resp = match path {
                            "/json/version" => Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from(
                                    json!({
                                        "Browser": "HeadlessChrome/130.0.0.0",
                                        "Protocol-Version": "1.3",
                                        "webSocketDebuggerUrl": format!("ws://{addr}/devtools/browser/mock-uuid")
                                    })
                                    .to_string(),
                                )))
                                .unwrap(),
                            "/json/list" | "/json" => Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from(
                                    json!([{
                                        "id": "TARGET-1",
                                        "type": "page",
                                        "title": "Test Page",
                                        "webSocketDebuggerUrl": format!("ws://{addr}/devtools/page/TARGET-1"),
                                        "devtoolsFrontendUrl": format!("/devtools/inspector.html?ws={addr}/devtools/page/TARGET-1")
                                    }])
                                    .to_string(),
                                )))
                                .unwrap(),
                            "/json/protocol" => Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from(r#"{"domains":[{"domain":"Page"}]}"#)))
                                .unwrap(),
                            _ => Response::builder()
                                .status(StatusCode::NOT_FOUND)
                                .body(Full::new(Bytes::new()))
                                .unwrap(),
                        };
                        Ok::<_, std::convert::Infallible>(resp)
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(io, svc)
                        .await;
                }
            });
        }
    });

    (addr, recorded)
}

async fn http_get_json(addr: SocketAddr, path: &str) -> (u16, Value) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf);
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let body = text.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
    (status, serde_json::from_str(body).unwrap())
}

// Regression caught: INV-06 — /json/version, /json/list, and /json must rewrite
// webSocketDebuggerUrl to the CDP proxy listener while /json/protocol passes untouched.
#[tokio::test]
async fn cdp_rewrites_discovery_endpoints_to_proxy_websocket_url() {
    let (mock_addr, _recorded) = start_mock_chromium_cdp().await;
    let upstream = UpstreamCdp::from_url(&format!("http://{mock_addr}")).unwrap();
    let audit = Arc::new(MemoryAuditSink::new());

    let proxy = CdpProxy::start(
        "127.0.0.1:0".parse().unwrap(),
        upstream,
        Arc::new(PolicyConfig::default()),
        Arc::new(NoopCdpHook),
        audit,
    )
    .await
    .unwrap();
    let proxy_addr = proxy.local_addr();

    let (st_ver, ver) = http_get_json(proxy_addr, "/json/version").await;
    assert_eq!(st_ver, 200);
    assert_eq!(
        ver["webSocketDebuggerUrl"],
        format!("ws://{proxy_addr}/devtools/browser/mock-uuid")
    );

    for list_path in ["/json/list", "/json"] {
        let (st, arr) = http_get_json(proxy_addr, list_path).await;
        assert_eq!(st, 200);
        assert_eq!(
            arr[0]["webSocketDebuggerUrl"],
            format!("ws://{proxy_addr}/devtools/page/TARGET-1")
        );
        assert_eq!(
            arr[0]["devtoolsFrontendUrl"],
            format!("/devtools/inspector.html?ws={proxy_addr}/devtools/page/TARGET-1")
        );
    }

    let (st_proto, proto) = http_get_json(proxy_addr, "/json/protocol").await;
    assert_eq!(st_proto, 200);
    assert_eq!(proto["domains"][0]["domain"], "Page");

    proxy.shutdown().await;
}

// Regression caught: Split TCP packets on a live socket must route cleanly to
// HTTP discovery without truncating or corrupting the request line/headers.
#[tokio::test]
async fn cdp_split_packet_http_discovery_routes_cleanly() {
    let (mock_addr, _recorded) = start_mock_chromium_cdp().await;
    let upstream = UpstreamCdp::from_url(&format!("http://{mock_addr}")).unwrap();
    let proxy = CdpProxy::start(
        "127.0.0.1:0".parse().unwrap(),
        upstream,
        Arc::new(PolicyConfig::default()),
        Arc::new(NoopCdpHook),
        Arc::new(MemoryAuditSink::new()),
    )
    .await
    .unwrap();

    let mut stream = TcpStream::connect(proxy.local_addr()).await.unwrap();
    stream.set_nodelay(true).unwrap();
    stream.write_all(b"GET /json/ver").await.unwrap();
    stream.flush().await.unwrap();
    let rest = format!(
        "sion HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
        proxy.local_addr()
    );
    stream.write_all(rest.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();

    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf);
    assert!(
        text.starts_with("HTTP/1.1 200"),
        "unexpected response: {text}"
    );
    assert!(text.contains(&format!(
        "ws://{}/devtools/browser/mock-uuid",
        proxy.local_addr()
    )));

    proxy.shutdown().await;
}

// Regression caught: INV-07 — Flattened Target sessionIds across browser, tab,
// OOPIF, and worker sessions multiplex cleanly, client Fetch.enable passes
// untouched, and the proxy never injects its own Fetch.enable.
#[tokio::test]
async fn cdp_multiplexes_flattened_targets_and_passes_client_fetch_enable_untouched() {
    let (mock_addr, recorded) = start_mock_chromium_cdp().await;
    let upstream = UpstreamCdp::from_url(&format!("http://{mock_addr}")).unwrap();
    let proxy = CdpProxy::start(
        "127.0.0.1:0".parse().unwrap(),
        upstream,
        Arc::new(PolicyConfig::default()),
        Arc::new(NoopCdpHook),
        Arc::new(MemoryAuditSink::new()),
    )
    .await
    .unwrap();

    let ws_url = proxy.ws_endpoint("/devtools/browser/mock-uuid");
    let (mut ws, _) = tokio_tungstenite::connect_async(&ws_url).await.unwrap();

    let cmds = [
        json!({"id": 1, "method": "Target.setAutoAttach", "params": {"autoAttach": true, "flatten": true}}),
        json!({"id": 2, "sessionId": "S-TAB-1", "method": "Fetch.enable", "params": {"patterns": [{"urlPattern": "*"}]}}),
        json!({"id": 3, "sessionId": "S-OOPIF-2", "method": "Page.navigate", "params": {"url": "about:blank"}}),
        json!({"id": 4, "sessionId": "S-WORKER-3", "method": "Runtime.enable", "params": {}}),
    ];

    for cmd in &cmds {
        ws.send(Message::Text(cmd.to_string().into()))
            .await
            .unwrap();
        let reply = ws.next().await.unwrap().unwrap();
        let Message::Text(reply_text) = reply else {
            panic!("expected text reply");
        };
        let v: Value = serde_json::from_str(&reply_text).unwrap();
        assert_eq!(v["id"], cmd["id"]);
        assert_eq!(v.get("sessionId"), cmd.get("sessionId"));
        assert_eq!(v["result"]["echoedMethod"], cmd["method"]);
    }

    let seen = recorded.lock().unwrap().clone();
    assert_eq!(
        seen.len(),
        4,
        "proxy must forward exactly the 4 client commands and inject 0"
    );
    assert_eq!(
        seen.iter()
            .filter(|m| m["method"] == "Fetch.enable")
            .count(),
        1,
        "only the client's own Fetch.enable may reach upstream"
    );

    proxy.shutdown().await;
}

// Regression caught: INV-07 & INV-08 — Live WebSocket gating blocks all 4
// default escape methods, Target.sendMessageToTarget smuggling, malformed JSON,
// and binary frames without crashing or forwarding them upstream.
#[tokio::test]
async fn cdp_blocks_escape_methods_nested_smuggling_and_malformed_frames_over_ws() {
    let (mock_addr, recorded) = start_mock_chromium_cdp().await;
    let upstream = UpstreamCdp::from_url(&format!("http://{mock_addr}")).unwrap();
    let audit = Arc::new(MemoryAuditSink::new());
    let proxy = CdpProxy::start(
        "127.0.0.1:0".parse().unwrap(),
        upstream,
        Arc::new(PolicyConfig::default()),
        Arc::new(NoopCdpHook),
        audit.clone(),
    )
    .await
    .unwrap();

    let ws_url = proxy.ws_endpoint("/devtools/browser/mock-uuid");
    let (mut ws, _) = tokio_tungstenite::connect_async(&ws_url).await.unwrap();

    let blocked_frames = [
        json!({"id": 10, "sessionId": "S-TAB-1", "method": "Network.getAllCookies"}).to_string(),
        json!({"id": 11, "sessionId": "S-TAB-1", "method": "Storage.getCookies"}).to_string(),
        json!({"id": 12, "sessionId": "S-TAB-1", "method": "DOM.setFileInputFiles"}).to_string(),
        json!({"id": 13, "method": "Browser.setDownloadBehavior"}).to_string(),
        json!({
            "id": 14,
            "method": "Target.sendMessageToTarget",
            "params": {
                "sessionId": "S-TAB-1",
                "message": json!({"id": 99, "method": "Network.getAllCookies"}).to_string()
            }
        })
        .to_string(),
        "{malformed-json".to_owned(),
        "[1, 2, 3]".to_owned(),
    ];

    for raw in &blocked_frames {
        ws.send(Message::Text(raw.clone().into())).await.unwrap();
        let reply = ws.next().await.unwrap().unwrap();
        let Message::Text(reply_text) = reply else {
            panic!("expected JSON-RPC error reply");
        };
        let v: Value = serde_json::from_str(&reply_text).unwrap();
        assert!(
            v.get("error").is_some(),
            "expected JSON-RPC error for {raw}"
        );
    }

    // Binary frame must also fail closed without disconnecting the session.
    ws.send(Message::Binary(vec![0xDE, 0xAD, 0xBE, 0xEF].into()))
        .await
        .unwrap();
    let bin_reply = ws.next().await.unwrap().unwrap();
    let Message::Text(bin_text) = bin_reply else {
        panic!("expected JSON-RPC error for binary frame");
    };
    assert!(serde_json::from_str::<Value>(&bin_text)
        .unwrap()
        .get("error")
        .is_some());

    // Session stays healthy after malformed & blocked frames: benign command succeeds.
    let ok_cmd = json!({"id": 100, "method": "Browser.getVersion"});
    ws.send(Message::Text(ok_cmd.to_string().into()))
        .await
        .unwrap();
    let ok_reply = ws.next().await.unwrap().unwrap();
    let Message::Text(ok_text) = ok_reply else {
        panic!("expected text reply");
    };
    let ok_val: Value = serde_json::from_str(&ok_text).unwrap();
    assert_eq!(ok_val["id"], 100);
    assert_eq!(ok_val["result"]["echoedMethod"], "Browser.getVersion");

    // Upstream received ONLY the single benign command.
    let seen = recorded.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0]["method"], "Browser.getVersion");
    assert!(
        audit
            .snapshot()
            .iter()
            .filter(|e| e.action == AuditAction::Block)
            .count()
            >= 8
    );

    proxy.shutdown().await;
}

// Regression caught: browsesieve CLI binary exits non-zero before binding if
// given a missing or malformed YAML policy file or invalid --upstream-cdp URL.
#[test]
fn cli_binary_fails_closed_non_zero_on_invalid_config_or_upstream_url() {
    let bin = env!("CARGO_BIN_EXE_browsesieve");

    let missing = Command::new(bin)
        .args(["--config", "/nonexistent/browsesieve.yaml"])
        .output()
        .unwrap();
    assert!(
        !missing.status.success(),
        "missing config must exit non-zero"
    );

    let bad_upstream = Command::new(bin)
        .args([
            "--egress-listen",
            "127.0.0.1:0",
            "--cdp-listen",
            "127.0.0.1:0",
            "--upstream-cdp",
            "ftp://invalid-scheme:9223",
        ])
        .output()
        .unwrap();
    assert!(
        !bad_upstream.status.success(),
        "invalid --upstream-cdp must exit non-zero"
    );
}

// Regression caught: CdpHook::on_client_command Deny blocks live WebSocket
// commands before reaching upstream (recording Block audit event with custom
// reason), and CdpHook::on_upstream_message rewrites upstream Chromium frames.
#[tokio::test]
async fn cdp_hook_denies_client_commands_and_rewrites_upstream_frames_over_ws() {
    struct SanitizingCdpHook;

    impl CdpHook for SanitizingCdpHook {
        fn on_client_command(&self, ctx: &CdpCommandContext) -> HookDecision {
            if ctx.method == "Page.printToPDF" {
                HookDecision::Deny {
                    reason: "m2_taint_pdf_denied".to_owned(),
                }
            } else {
                HookDecision::Allow
            }
        }

        fn on_upstream_message(&self, raw_json: &str) -> Option<String> {
            let mut val: Value = serde_json::from_str(raw_json).ok()?;
            if let Some(res) = val.get_mut("result").and_then(Value::as_object_mut) {
                res.insert("sanitizedByHook".to_owned(), Value::Bool(true));
                return Some(val.to_string());
            }
            None
        }
    }

    let (mock_addr, recorded) = start_mock_chromium_cdp().await;
    let upstream = UpstreamCdp::from_url(&format!("http://{mock_addr}")).unwrap();
    let audit = Arc::new(MemoryAuditSink::new());
    let proxy = CdpProxy::start(
        "127.0.0.1:0".parse().unwrap(),
        upstream,
        Arc::new(PolicyConfig::default()),
        Arc::new(SanitizingCdpHook),
        audit.clone(),
    )
    .await
    .unwrap();

    let ws_url = proxy.ws_endpoint("/devtools/browser/mock-uuid");
    let (mut ws, _) = tokio_tungstenite::connect_async(&ws_url).await.unwrap();

    // 1. Command denied by CdpHook::on_client_command never reaches upstream.
    let pdf_cmd = json!({"id": 77, "sessionId": "S-TAB-9", "method": "Page.printToPDF"});
    ws.send(Message::Text(pdf_cmd.to_string().into()))
        .await
        .unwrap();
    let Message::Text(deny_text) = ws.next().await.unwrap().unwrap() else {
        panic!("expected JSON-RPC error text frame");
    };
    let deny_val: Value = serde_json::from_str(&deny_text).unwrap();
    assert_eq!(deny_val["id"], 77);
    assert_eq!(deny_val["sessionId"], "S-TAB-9");
    assert!(deny_val["error"]["message"]
        .as_str()
        .unwrap_or("")
        .contains("m2_taint_pdf_denied"));

    // 2. Permitted command reaches upstream and upstream reply is rewritten by CdpHook::on_upstream_message.
    let ok_cmd = json!({"id": 78, "method": "Browser.getVersion"});
    ws.send(Message::Text(ok_cmd.to_string().into()))
        .await
        .unwrap();
    let Message::Text(ok_text) = ws.next().await.unwrap().unwrap() else {
        panic!("expected rewritten JSON text frame");
    };
    let ok_val: Value = serde_json::from_str(&ok_text).unwrap();
    assert_eq!(ok_val["id"], 78);
    assert_eq!(ok_val["result"]["echoedMethod"], "Browser.getVersion");
    assert_eq!(ok_val["result"]["sanitizedByHook"], true);

    let seen = recorded.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0]["method"], "Browser.getVersion");
    assert!(audit
        .snapshot()
        .iter()
        .any(|e| { e.action == AuditAction::Block && e.reason == "m2_taint_pdf_denied" }));

    proxy.shutdown().await;
}
