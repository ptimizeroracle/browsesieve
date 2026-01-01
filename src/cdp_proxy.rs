//! Unified HTTP `/json/*` discovery rewriter and CDP WebSocket multiplexing
//! proxy (`--cdp-endpoint` / `--cdp-listen`).
//!
//! # Module Contract
//! - Uses a bounded [`PrefixedStream`] header peek (up to 16 KiB, waiting for
//!   `\r\n\r\n` so split TCP packets never break routing) to multiplex HTTP
//!   `/json/*` discovery requests and `Upgrade: websocket` CDP sessions on one
//!   local TCP listener.
//! - Rewrites `webSocketDebuggerUrl` (and `ws=` query links in
//!   `devtoolsFrontendUrl`) on `GET /json/version`, `/json/list`, and `/json`
//!   to `ws://<proxy_listen_addr>/...` so Playwright `connectOverCDP('http://...')`
//!   clients cannot bypass CDP gating; passes `/json/protocol` untouched.
//! - **Never** originates or injects `Fetch.enable`. Client `Fetch.enable`
//!   commands (e.g. Playwright `page.route()`) and flattened `Target`
//!   `sessionId` frames across tabs, OOPIFs, and workers pass through cleanly.
//! - Gates `cdp_gates.block_methods`, policy-controlled script methods
//!   (`Runtime.evaluate`, `Runtime.callFunctionOn`,
//!   `Page.addScriptToEvaluateOnNewDocument`), and nested
//!   `Target.sendMessageToTarget` payloads. Blocked commands and malformed JSON
//!   fail closed with spec-valid JSON-RPC `{id, sessionId?, error}` replies and
//!   zero panics.

use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use http::{Method, Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde_json::{json, Value};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::handshake::server::{
    ErrorResponse as WsHandshakeError, Request as WsRequest, Response as WsResponse,
};
use tokio_tungstenite::tungstenite::Message;

pub use crate::audit::{AuditAction, AuditComponent, AuditEvent, AuditSink, HookDecision};
use crate::config::{
    is_loopback_or_unspecified_host, is_non_canonical_numeric_ipv4, is_valid_cdp_method_name,
    normalize_host, CdpMethodPolicyDecision, PolicyConfig,
};

/// Maximum HTTP request header bytes buffered during the split-packet-safe peek.
pub const MAX_PEEK_HEADER_BYTES: usize = 16 * 1024;

/// Maximum time allowed for a client to send the initial HTTP header terminator.
const PEEK_HEADER_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum recursive unwrapping depth for nested `Target.sendMessageToTarget`.
const MAX_CDP_NESTING_DEPTH: usize = 4;

/// Maximum inbound/outbound channel capacity for the WebSocket client writer.
const WS_WRITE_CHANNEL_CAPACITY: usize = 256;

/// Monotonic per-connection ID generator for passive CDP frame correlation.
static NEXT_CDP_CONN_ID: AtomicU64 = AtomicU64::new(1);

/// Errors returned when configuring or starting [`CdpProxy`].
#[derive(Debug, Error)]
pub enum CdpError {
    /// Upstream CDP URL was malformed or used an unsupported scheme.
    #[error("invalid upstream CDP URL '{url}': {reason}")]
    InvalidUpstreamUrl {
        /// Raw upstream URL string.
        url: String,
        /// Validation failure details.
        reason: &'static str,
    },
    /// Failed to bind the local CDP proxy listener.
    #[error("failed to bind CDP proxy on {addr}: {source}")]
    Bind {
        /// Requested bind address.
        addr: SocketAddr,
        /// Underlying OS bind error.
        #[source]
        source: io::Error,
    },
    /// Upstream `/json/*` discovery payload could not be parsed or rewritten.
    #[error("invalid upstream CDP discovery JSON: {0}")]
    InvalidDiscoveryJson(String),
    /// Configured `--cdp-public-host` authority was malformed or unspecified.
    #[error("invalid --cdp-public-host '{host}': {reason}")]
    InvalidPublicHost {
        /// Raw public host value.
        host: String,
        /// Validation failure details.
        reason: &'static str,
    },
}

/// Validated upstream Chromium DevTools endpoint descriptor.
///
/// Accepts either an HTTP discovery base (`http://127.0.0.1:9223`) or a full
/// WebSocket debugger URL (`ws://127.0.0.1:9223/devtools/browser/<id>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamCdp {
    /// Upstream host (IPv6 brackets stripped).
    pub host: String,
    /// Whether `host` is an IPv6 literal.
    pub is_ipv6: bool,
    /// Upstream TCP port (`1..=65535`).
    pub port: u16,
    /// Optional default WebSocket path when constructed from a `ws://` URL.
    pub default_ws_path: Option<String>,
}

impl UpstreamCdp {
    /// Parses an `http://` or `ws://` upstream Chromium CDP endpoint URL.
    pub fn from_url(raw: &str) -> Result<Self, CdpError> {
        let trimmed = raw.trim();
        let (scheme, rest) =
            trimmed
                .split_once("://")
                .ok_or_else(|| CdpError::InvalidUpstreamUrl {
                    url: raw.to_owned(),
                    reason: "expected http:// or ws:// URL",
                })?;
        let scheme_lower = scheme.to_ascii_lowercase();
        let is_ws = match scheme_lower.as_str() {
            "http" => false,
            "ws" => true,
            _ => {
                return Err(CdpError::InvalidUpstreamUrl {
                    url: raw.to_owned(),
                    reason: "only http:// and ws:// upstream CDP URLs are supported",
                });
            }
        };

        let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let authority = &rest[..auth_end];
        let path_part = &rest[auth_end..];
        if authority.is_empty() || authority.contains('@') {
            return Err(CdpError::InvalidUpstreamUrl {
                url: raw.to_owned(),
                reason: "missing authority or forbidden userinfo",
            });
        }

        let (host, port, is_ipv6) = if let Some(after_open) = authority.strip_prefix('[') {
            let (ip, after_close) =
                after_open
                    .split_once(']')
                    .ok_or_else(|| CdpError::InvalidUpstreamUrl {
                        url: raw.to_owned(),
                        reason: "unclosed IPv6 bracket",
                    })?;
            if ip.parse::<std::net::Ipv6Addr>().is_err() {
                return Err(CdpError::InvalidUpstreamUrl {
                    url: raw.to_owned(),
                    reason: "invalid IPv6 literal",
                });
            }
            let port = if after_close.is_empty() {
                80
            } else if let Some(p) = after_close.strip_prefix(':') {
                parse_nonzero_port(p).ok_or_else(|| CdpError::InvalidUpstreamUrl {
                    url: raw.to_owned(),
                    reason: "invalid port",
                })?
            } else {
                return Err(CdpError::InvalidUpstreamUrl {
                    url: raw.to_owned(),
                    reason: "unexpected characters after IPv6 bracket",
                });
            };
            (ip.to_ascii_lowercase(), port, true)
        } else if let Some((h, p)) = authority.rsplit_once(':') {
            if h.is_empty() || h.contains(':') {
                return Err(CdpError::InvalidUpstreamUrl {
                    url: raw.to_owned(),
                    reason: "malformed host:port",
                });
            }
            let port = parse_nonzero_port(p).ok_or_else(|| CdpError::InvalidUpstreamUrl {
                url: raw.to_owned(),
                reason: "invalid port",
            })?;
            let norm_h = normalize_host(h);
            if norm_h.is_empty() {
                return Err(CdpError::InvalidUpstreamUrl {
                    url: raw.to_owned(),
                    reason: "empty host after normalization",
                });
            }
            (norm_h, port, false)
        } else {
            let norm_h = normalize_host(authority);
            if norm_h.is_empty() {
                return Err(CdpError::InvalidUpstreamUrl {
                    url: raw.to_owned(),
                    reason: "empty host after normalization",
                });
            }
            (norm_h, 80, false)
        };

        let default_ws_path = if is_ws && !path_part.is_empty() && path_part != "/" {
            Some(path_part.to_owned())
        } else {
            None
        };

        Ok(Self {
            host,
            is_ipv6,
            port,
            default_ws_path,
        })
    }

    /// Formats `<host>:<port>` (with IPv6 brackets when needed) for TCP dialing.
    #[must_use]
    pub fn authority(&self) -> String {
        if self.is_ipv6 {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// Returns the HTTP `Host` header value sent to upstream Chromium.
    ///
    /// Chromium's DevTools HTTP/WS server rejects non-IP, non-`localhost` `Host`
    /// headers as a DNS-rebinding defense (HTTP 500). When connecting across a
    /// Docker bridge to a service name (e.g. `http://chromium:9223`), we dial
    /// `chromium:9223` while sending `Host: localhost:9223` (DD-05 / INV-07).
    #[must_use]
    pub fn http_host_header(&self) -> String {
        if self.is_ipv6
            || self.host.parse::<IpAddr>().is_ok()
            || self.host.eq_ignore_ascii_case("localhost")
        {
            self.authority()
        } else {
            format!("localhost:{}", self.port)
        }
    }

    /// Returns `true` if the upstream host names a loopback or unspecified address.
    #[must_use]
    pub fn is_loopback(&self) -> bool {
        is_loopback_or_unspecified_host(&self.host)
    }

    /// Builds the upstream WebSocket URL corresponding to a client WebSocket
    /// request path+query.
    #[must_use]
    pub fn ws_url_for_path(&self, client_path: &str) -> String {
        let effective_path =
            if (client_path.is_empty() || client_path == "/") && self.default_ws_path.is_some() {
                self.default_ws_path.as_deref().unwrap_or("/")
            } else if client_path.is_empty() {
                "/"
            } else {
                client_path
            };
        format!("ws://{}{}", self.authority(), effective_path)
    }
}

/// Metadata passed to [`CdpHook::on_client_command`] for Milestone 2 taint
/// enforcement.
#[derive(Debug, Clone)]
pub struct CdpCommandContext {
    /// JSON-RPC `id` when present.
    pub id: Option<Value>,
    /// Flattened CDP `sessionId` when present.
    pub session_id: Option<String>,
    /// Target identifier when unwrapped from `Target.sendMessageToTarget`
    /// carrying `params.targetId` (SEC-03).
    pub target_id: Option<String>,
    /// Validated `Domain.method` name.
    pub method: String,
    /// Optional command `params` value.
    pub params: Option<Value>,
    /// `true` when this command was unwrapped from `Target.sendMessageToTarget`.
    pub nested_in_send_message: bool,
}

/// Narrow synchronous extension seam for Milestone 2 taint tracking and
/// AXTree/DOMSnapshot hygiene.
///
/// All M2 connection-scoped methods default cleanly to the M1 methods so
/// existing M1 implementers continue compiling unchanged.
pub trait CdpHook: Send + Sync {
    /// Invoked on every syntactically valid client CDP command (including
    /// commands nested inside `Target.sendMessageToTarget`) after static policy
    /// checks pass.
    fn on_client_command(&self, _ctx: &CdpCommandContext) -> HookDecision {
        HookDecision::Allow
    }

    /// Connection-scoped variant of [`CdpHook::on_client_command`] receiving the
    /// monotonic WebSocket `conn_id` for passive `(conn_id, session_id, id)`
    /// correlation (DD-02). Defaults to delegating to [`CdpHook::on_client_command`].
    fn on_client_command_for_conn(&self, _conn_id: u64, ctx: &CdpCommandContext) -> HookDecision {
        self.on_client_command(ctx)
    }

    /// Async variant of [`CdpHook::on_client_command_for_conn`] allowing optional
    /// external webhook escalation (e.g. `TaintedSensitiveNav` on `Page.navigate`)
    /// without holding internal mutexes across `.await`. Defaults to delegating
    /// directly to [`CdpHook::on_client_command_for_conn`].
    fn on_client_command_async<'a>(
        &'a self,
        conn_id: u64,
        ctx: &'a CdpCommandContext,
    ) -> Pin<Box<dyn Future<Output = HookDecision> + Send + 'a>> {
        let decision = self.on_client_command_for_conn(conn_id, ctx);
        Box::pin(async move { decision })
    }

    /// Invoked on every upstream Chromium -> client CDP text frame.
    ///
    /// Returning `Some(rewritten)` replaces the frame sent to the client;
    /// returning `None` forwards the original frame verbatim.
    fn on_upstream_message(&self, _raw_json: &str) -> Option<String> {
        None
    }

    /// Connection-scoped variant of [`CdpHook::on_upstream_message`] receiving
    /// the monotonic WebSocket `conn_id` (DD-02). Defaults to delegating to
    /// [`CdpHook::on_upstream_message`].
    fn on_upstream_frame(&self, _conn_id: u64, raw_json: &str) -> Option<String> {
        self.on_upstream_message(raw_json)
    }

    /// Invoked when a proxied CDP WebSocket connection is established with its
    /// monotonic `conn_id` and client request path (e.g. `/devtools/page/<id>`),
    /// enabling passive target-to-context attribution (SEC-03).
    fn on_ws_connection_opened(&self, _conn_id: u64, _client_path: &str) {}

    /// Invoked when a proxied CDP WebSocket connection terminates so hooks can
    /// reclaim any per-connection correlation state cleanly.
    fn on_connection_closed(&self, _conn_id: u64) {}
}

/// Default no-op [`CdpHook`] used in Milestone 1.
#[derive(Debug, Default)]
pub struct NoopCdpHook;

impl CdpHook for NoopCdpHook {}

/// Running unified HTTP `/json/*` + CDP WebSocket proxy.
pub struct CdpProxy;

/// Handle to a running [`CdpProxy`] listener.
pub struct CdpProxyHandle {
    local_addr: SocketAddr,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
}

impl CdpProxyHandle {
    /// Bound local socket address of the CDP proxy.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// HTTP discovery endpoint URL suitable for Playwright `connectOverCDP('http://...')`.
    #[must_use]
    pub fn http_endpoint(&self) -> String {
        format!("http://{}", self.local_addr)
    }

    /// WebSocket endpoint URL for a given debugger path (e.g. `"/devtools/browser/1"`).
    #[must_use]
    pub fn ws_endpoint(&self, path: &str) -> String {
        let norm_path = if path.starts_with('/') {
            path.to_owned()
        } else {
            format!("/{path}")
        };
        format!("ws://{}{}", self.local_addr, norm_path)
    }

    /// Stops accepting new connections and awaits accept-loop shutdown.
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for CdpProxyHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

struct CdpState {
    local_addr: SocketAddr,
    public_host: Option<String>,
    upstream: UpstreamCdp,
    config: Arc<PolicyConfig>,
    hook: Arc<dyn CdpHook>,
    audit: Arc<dyn AuditSink>,
}

fn is_unspecified_ipv6_or_zero_net(v6: Ipv6Addr) -> bool {
    if v6.is_unspecified() {
        return true;
    }
    if v6.is_loopback() {
        return false;
    }
    if let Some(v4) = v6.to_ipv4_mapped() {
        return v4.octets()[0] == 0;
    }
    let segs = v6.segments();
    // Reject IPv4-compatible ::/96 (excluding ::1) and NAT64 64:ff9b::/96
    // embeddings of IPv4 0.0.0.0/8 (F-005).
    if segs[0..6] == [0, 0, 0, 0, 0, 0] || segs[0..6] == [0x0064, 0xff9b, 0, 0, 0, 0] {
        let bytes = v6.octets();
        return bytes[12] == 0;
    }
    false
}

/// Validates a `--cdp-public-host` or HTTP `Host` authority for `/json/*`
/// discovery rewriting.
///
/// Rejects empty values, whitespace/control chars, userinfo (`@`), schemes,
/// paths, port `0`, invalid hostnames, non-canonical numeric IPv4 encodings
/// (`0`, `0x0`, `0000.0.0.0`, `0177.0.0.1`, `127.1`), IPv4 `0.0.0.0/8`, and
/// IPv6 unspecified or IPv4-mapped/compatible/NAT64 `0.0.0.0/8` addresses
/// (F-005). When `default_port` is `Some(p)` and the input omits a port, `:p`
/// is appended automatically.
pub fn validate_public_authority(raw: &str, default_port: Option<u16>) -> Result<String, CdpError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7F || matches!(b, b'@' | b'/' | b'\\' | b'?' | b'#'))
    {
        return Err(CdpError::InvalidPublicHost {
            host: raw.to_owned(),
            reason: "empty or contains forbidden whitespace, control, userinfo, or path characters",
        });
    }

    if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((ip_part, after)) = rest.split_once(']') else {
            return Err(CdpError::InvalidPublicHost {
                host: raw.to_owned(),
                reason: "unclosed IPv6 bracket",
            });
        };
        if ip_part.contains('%') {
            return Err(CdpError::InvalidPublicHost {
                host: raw.to_owned(),
                reason: "IPv6 zone IDs are forbidden",
            });
        }
        let v6: Ipv6Addr = ip_part.parse().map_err(|_| CdpError::InvalidPublicHost {
            host: raw.to_owned(),
            reason: "invalid IPv6 literal",
        })?;
        if is_unspecified_ipv6_or_zero_net(v6) {
            return Err(CdpError::InvalidPublicHost {
                host: raw.to_owned(),
                reason:
                    "unspecified IPv6 or embedded 0.0.0.0/8 address is not reachable by clients",
            });
        }
        let port = if after.is_empty() {
            default_port
        } else if let Some(p_str) = after.strip_prefix(':') {
            Some(
                parse_nonzero_port(p_str).ok_or_else(|| CdpError::InvalidPublicHost {
                    host: raw.to_owned(),
                    reason: "invalid port (must be 1..=65535)",
                })?,
            )
        } else {
            return Err(CdpError::InvalidPublicHost {
                host: raw.to_owned(),
                reason: "unexpected characters after IPv6 bracket",
            });
        };
        return Ok(match port {
            Some(p) => format!("[{v6}]:{p}"),
            None => format!("[{v6}]"),
        });
    }

    if trimmed.contains(['[', ']']) {
        return Err(CdpError::InvalidPublicHost {
            host: raw.to_owned(),
            reason: "malformed IPv6 bracket",
        });
    }

    // Bare unbracketed IPv6 literal (e.g. `::1` passed to `--cdp-public-host`).
    if let Ok(v6) = trimmed.parse::<Ipv6Addr>() {
        if is_unspecified_ipv6_or_zero_net(v6) {
            return Err(CdpError::InvalidPublicHost {
                host: raw.to_owned(),
                reason:
                    "unspecified IPv6 or embedded 0.0.0.0/8 address is not reachable by clients",
            });
        }
        return Ok(match default_port {
            Some(p) => format!("[{v6}]:{p}"),
            None => format!("[{v6}]"),
        });
    }

    let (raw_host, port) = if let Some((h, p)) = trimmed.rsplit_once(':') {
        if h.is_empty() || h.contains(':') {
            return Err(CdpError::InvalidPublicHost {
                host: raw.to_owned(),
                reason: "malformed host:port authority",
            });
        }
        let parsed_port = parse_nonzero_port(p).ok_or_else(|| CdpError::InvalidPublicHost {
            host: raw.to_owned(),
            reason: "invalid port (must be 1..=65535)",
        })?;
        (h, Some(parsed_port))
    } else {
        (trimmed, default_port)
    };

    if is_non_canonical_numeric_ipv4(raw_host) {
        return Err(CdpError::InvalidPublicHost {
            host: raw.to_owned(),
            reason: "non-canonical numeric IPv4 encoding is forbidden",
        });
    }

    let norm = normalize_host(raw_host);
    if let Ok(v4) = norm.parse::<Ipv4Addr>() {
        if raw_host.ends_with('.') {
            return Err(CdpError::InvalidPublicHost {
                host: raw.to_owned(),
                reason: "trailing-dot IPv4 literal is forbidden",
            });
        }
        if v4.octets()[0] == 0 {
            return Err(CdpError::InvalidPublicHost {
                host: raw.to_owned(),
                reason: "unspecified IPv4 address in 0.0.0.0/8 is not reachable by clients",
            });
        }
        return Ok(match port {
            Some(p) => format!("{v4}:{p}"),
            None => v4.to_string(),
        });
    }

    if norm.is_empty()
        || norm.len() > 253
        || norm.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
    {
        return Err(CdpError::InvalidPublicHost {
            host: raw.to_owned(),
            reason: "invalid hostname",
        });
    }

    Ok(match port {
        Some(p) => format!("{norm}:{p}"),
        None => norm,
    })
}

impl CdpProxy {
    /// Binds and launches the unified HTTP `/json/*` + WebSocket CDP proxy.
    pub async fn start(
        bind_addr: SocketAddr,
        upstream: UpstreamCdp,
        config: Arc<PolicyConfig>,
        hook: Arc<dyn CdpHook>,
        audit: Arc<dyn AuditSink>,
    ) -> Result<CdpProxyHandle, CdpError> {
        Self::start_with_public_host(bind_addr, upstream, None, config, hook, audit).await
    }

    /// Binds and launches the unified HTTP `/json/*` + WebSocket CDP proxy with
    /// an optional explicit `--cdp-public-host` authority for container-safe
    /// `/json/*` discovery rewriting (DD-05 / INV-07).
    pub async fn start_with_public_host(
        bind_addr: SocketAddr,
        upstream: UpstreamCdp,
        public_host: Option<String>,
        config: Arc<PolicyConfig>,
        hook: Arc<dyn CdpHook>,
        audit: Arc<dyn AuditSink>,
    ) -> Result<CdpProxyHandle, CdpError> {
        // Validate syntax before binding so invalid `--cdp-public-host` fails closed early.
        if let Some(ref raw_pub) = public_host {
            let _ = validate_public_authority(raw_pub, Some(1))?;
        }

        let listener = TcpListener::bind(bind_addr)
            .await
            .map_err(|source| CdpError::Bind {
                addr: bind_addr,
                source,
            })?;
        let local_addr = listener.local_addr().map_err(|source| CdpError::Bind {
            addr: bind_addr,
            source,
        })?;

        let validated_public_host = match public_host {
            Some(raw_pub) => Some(validate_public_authority(
                &raw_pub,
                Some(local_addr.port()),
            )?),
            None => None,
        };

        let state = Arc::new(CdpState {
            local_addr,
            public_host: validated_public_host,
            upstream,
            config,
            hook,
            audit,
        });

        let (shutdown_tx, mut shutdown_rx) = oneshot::channel();
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => {
                        break;
                    }
                    accepted = listener.accept() => {
                        let Ok((stream, _peer)) = accepted else {
                            continue;
                        };
                        let conn_state = Arc::clone(&state);
                        tokio::spawn(async move {
                            handle_tcp_connection(stream, conn_state).await;
                        });
                    }
                }
            }
        });

        Ok(CdpProxyHandle {
            local_addr,
            shutdown_tx: Some(shutdown_tx),
            task: Some(task),
        })
    }
}

/// Safe (`#![forbid(unsafe_code)]`) stream adapter that replays an already-peeked
/// byte prefix before delegating subsequent reads directly to the underlying
/// async stream.
pub struct PrefixedStream<S> {
    prefix: Vec<u8>,
    offset: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    /// Wraps `inner` with `prefix` bytes that will be yielded first on read.
    #[must_use]
    pub fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            offset: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.offset < self.prefix.len() {
            let remaining = &self.prefix[self.offset..];
            let to_copy = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..to_copy]);
            self.offset += to_copy;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Reads from `stream` into a bounded buffer until `\r\n\r\n` is observed,
/// classifying whether the incoming HTTP/1.1 request is a WebSocket upgrade.
async fn peek_http_request_kind<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> io::Result<(Vec<u8>, bool)> {
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 1024];

    let read_fut = async {
        loop {
            if let Some(header_end) = find_header_terminator(&buf) {
                let is_ws = classify_websocket_upgrade_headers(&buf[..header_end]);
                return Ok((buf, is_ws));
            }
            if buf.len() >= MAX_PEEK_HEADER_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTP header exceeded bounded peek limit",
                ));
            }
            let remaining = MAX_PEEK_HEADER_BYTES - buf.len();
            let to_read = chunk.len().min(remaining);
            let n = stream.read(&mut chunk[..to_read]).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF before HTTP header terminator",
                ));
            }
            buf.extend_from_slice(&chunk[..n]);
        }
    };

    match tokio::time::timeout(PEEK_HEADER_TIMEOUT, read_fut).await {
        Ok(res) => res,
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "timed out waiting for HTTP headers",
        )),
    }
}

fn find_header_terminator(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| pos + 4)
}

/// Inspects a complete HTTP/1.1 header block (through `\r\n\r\n`) using
/// `httparse` to determine if it requests `Upgrade: websocket`.
#[must_use]
pub fn classify_websocket_upgrade_headers(header_bytes: &[u8]) -> bool {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut headers);
    let Ok(httparse::Status::Complete(_)) = req.parse(header_bytes) else {
        return false;
    };
    let mut has_upgrade_ws = false;
    let mut has_conn_upgrade = false;
    for h in req.headers {
        if h.name.eq_ignore_ascii_case("upgrade") {
            if let Ok(val) = std::str::from_utf8(h.value) {
                if val
                    .split(',')
                    .any(|tok| tok.trim().eq_ignore_ascii_case("websocket"))
                {
                    has_upgrade_ws = true;
                }
            }
        } else if h.name.eq_ignore_ascii_case("connection") {
            if let Ok(val) = std::str::from_utf8(h.value) {
                if val
                    .split(',')
                    .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
                {
                    has_conn_upgrade = true;
                }
            }
        }
    }
    has_upgrade_ws && has_conn_upgrade
}

async fn handle_tcp_connection(mut stream: TcpStream, state: Arc<CdpState>) {
    let Ok((prefix, is_ws)) = peek_http_request_kind(&mut stream).await else {
        return;
    };
    let prefixed = PrefixedStream::new(prefix, stream);
    if is_ws {
        handle_ws_connection(prefixed, state).await;
    } else {
        handle_http_discovery_connection(prefixed, state).await;
    }
}

async fn handle_http_discovery_connection(stream: PrefixedStream<TcpStream>, state: Arc<CdpState>) {
    let io = TokioIo::new(stream);
    let service = service_fn(move |req: Request<Incoming>| {
        let req_state = Arc::clone(&state);
        async move {
            Ok::<_, std::convert::Infallible>(handle_discovery_http_request(req, req_state).await)
        }
    });
    let _ = hyper::server::conn::http1::Builder::new()
        .keep_alive(false)
        .serve_connection(io, service)
        .await;
}

async fn handle_discovery_http_request(
    req: Request<Incoming>,
    state: Arc<CdpState>,
) -> Response<Full<Bytes>> {
    if req.method() != Method::GET {
        return json_status_response(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed");
    }

    let path = req.uri().path().to_owned();
    let norm_path = path.trim_end_matches('/');
    let is_supported = matches!(
        norm_path,
        "/json/version" | "/json/list" | "/json" | "/json/protocol"
    );
    if !is_supported {
        return json_status_response(StatusCode::NOT_FOUND, "cdp_http_path_not_found");
    }

    let discovery_authority = match resolve_discovery_authority(
        state.local_addr,
        state.public_host.as_deref(),
        req.headers(),
    ) {
        Ok(auth) => auth,
        Err(_) => {
            state.audit.record(
                AuditEvent::new(
                    AuditComponent::Cdp,
                    AuditAction::Block,
                    "cdp_invalid_discovery_host",
                )
                .with_method("GET")
                .with_url(&path)
                .with_status(StatusCode::BAD_REQUEST.as_u16()),
            );
            return json_status_response(StatusCode::BAD_REQUEST, "cdp_invalid_discovery_host");
        }
    };

    let upstream_path = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_owned())
        .unwrap_or_else(|| path.clone());

    let upstream_authority = state.upstream.authority();
    let upstream_host_header = state.upstream.http_host_header();
    let upstream_tcp = match TcpStream::connect(&upstream_authority).await {
        Ok(s) => s,
        Err(_) => {
            return json_status_response(StatusCode::BAD_GATEWAY, "upstream_cdp_connect_failed");
        }
    };

    let (mut sender, conn) = match hyper::client::conn::http1::Builder::new()
        .handshake(TokioIo::new(upstream_tcp))
        .await
    {
        Ok(pair) => pair,
        Err(_) => {
            return json_status_response(StatusCode::BAD_GATEWAY, "upstream_cdp_handshake_failed");
        }
    };
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let up_uri: Uri = match upstream_path.parse() {
        Ok(u) => u,
        Err(_) => {
            return json_status_response(StatusCode::BAD_REQUEST, "invalid_discovery_uri");
        }
    };

    let out_req = match Request::builder()
        .method(Method::GET)
        .uri(up_uri)
        .header(http::header::HOST, &upstream_host_header)
        .body(Full::new(Bytes::new()))
    {
        Ok(r) => r,
        Err(_) => {
            return json_status_response(StatusCode::INTERNAL_SERVER_ERROR, "request_build_error");
        }
    };

    let up_res = match sender.send_request(out_req).await {
        Ok(r) => r,
        Err(_) => {
            return json_status_response(StatusCode::BAD_GATEWAY, "upstream_cdp_request_failed");
        }
    };

    let status = up_res.status();
    let body_bytes = match up_res.into_body().collect().await {
        Ok(c) => c.to_bytes(),
        Err(_) => {
            return json_status_response(StatusCode::BAD_GATEWAY, "upstream_cdp_body_read_failed");
        }
    };

    if !status.is_success() {
        return Response::builder()
            .status(status)
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(Full::new(body_bytes))
            .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())));
    }

    let rewritten =
        match rewrite_discovery_json_for_authority(norm_path, &body_bytes, &discovery_authority) {
            Ok(bytes) => bytes,
            Err(_) => {
                state.audit.record(
                    AuditEvent::new(
                        AuditComponent::Cdp,
                        AuditAction::Block,
                        "cdp_invalid_discovery_json",
                    )
                    .with_method("GET")
                    .with_url(&path)
                    .with_status(StatusCode::BAD_GATEWAY.as_u16()),
                );
                return json_status_response(StatusCode::BAD_GATEWAY, "cdp_invalid_discovery_json");
            }
        };

    state.audit.record(
        AuditEvent::new(AuditComponent::Cdp, AuditAction::Allow, "cdp_discovery")
            .with_method("GET")
            .with_url(&path)
            .with_status(StatusCode::OK.as_u16()),
    );

    Response::builder()
        .status(StatusCode::OK)
        .header(
            http::header::CONTENT_TYPE,
            "application/json; charset=UTF-8",
        )
        .header(http::header::CONTENT_LENGTH, rewritten.len())
        .body(Full::new(Bytes::from(rewritten)))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
}

fn resolve_discovery_authority(
    local_addr: SocketAddr,
    public_host: Option<&str>,
    headers: &http::HeaderMap,
) -> Result<String, CdpError> {
    if let Some(auth) = public_host {
        return Ok(auth.to_owned());
    }
    if !local_addr.ip().is_unspecified() {
        return Ok(local_addr.to_string());
    }
    let mut host_vals = headers.get_all(http::header::HOST).iter();
    let Some(first) = host_vals.next() else {
        return Err(CdpError::InvalidPublicHost {
            host: String::new(),
            reason:
                "missing Host header on unspecified (0.0.0.0/::) bind without --cdp-public-host",
        });
    };
    if host_vals.next().is_some() {
        return Err(CdpError::InvalidPublicHost {
            host: String::new(),
            reason: "duplicate Host headers rejected",
        });
    }
    let raw_host = first.to_str().map_err(|_| CdpError::InvalidPublicHost {
        host: String::new(),
        reason: "non-UTF-8 Host header",
    })?;
    validate_public_authority(raw_host, None)
}

/// Rewrites `webSocketDebuggerUrl` (and `ws=` parameters inside
/// `devtoolsFrontendUrl`) in `/json/version`, `/json/list`, and `/json`
/// responses to point at `proxy_addr`, keeping `/json/protocol` untouched.
pub fn rewrite_discovery_json(
    norm_path: &str,
    body: &[u8],
    proxy_addr: SocketAddr,
) -> Result<Vec<u8>, CdpError> {
    rewrite_discovery_json_for_authority(norm_path, body, &proxy_addr.to_string())
}

/// Authority-based variant of [`rewrite_discovery_json`] supporting explicit
/// `--cdp-public-host` or validated HTTP `Host` headers (e.g. `browsesieve:9222`)
/// when bound to `0.0.0.0` or `[::]` (DD-05 / INV-07).
pub fn rewrite_discovery_json_for_authority(
    norm_path: &str,
    body: &[u8],
    authority: &str,
) -> Result<Vec<u8>, CdpError> {
    if norm_path == "/json/protocol" {
        return Ok(body.to_vec());
    }

    let mut parsed: Value =
        serde_json::from_slice(body).map_err(|e| CdpError::InvalidDiscoveryJson(e.to_string()))?;

    match norm_path {
        "/json/version" => {
            let obj = parsed
                .as_object_mut()
                .ok_or_else(|| CdpError::InvalidDiscoveryJson("expected JSON object".to_owned()))?;
            rewrite_target_object(obj, authority);
        }
        "/json/list" | "/json" => {
            let arr = parsed
                .as_array_mut()
                .ok_or_else(|| CdpError::InvalidDiscoveryJson("expected JSON array".to_owned()))?;
            for item in arr {
                if let Some(obj) = item.as_object_mut() {
                    rewrite_target_object(obj, authority);
                }
            }
        }
        _ => {}
    }

    serde_json::to_vec(&parsed).map_err(|e| CdpError::InvalidDiscoveryJson(e.to_string()))
}

fn rewrite_target_object(obj: &mut serde_json::Map<String, Value>, authority: &str) {
    if let Some(Value::String(ws_url)) = obj.get_mut("webSocketDebuggerUrl") {
        if let Some(rewritten) = rewrite_ws_debugger_url(ws_url, authority) {
            *ws_url = rewritten;
        }
    }
    if let Some(Value::String(frontend_url)) = obj.get_mut("devtoolsFrontendUrl") {
        if let Some(rewritten) = rewrite_devtools_frontend_url(frontend_url, authority) {
            *frontend_url = rewritten;
        }
    }
}

fn rewrite_ws_debugger_url(orig: &str, authority: &str) -> Option<String> {
    let (_scheme, rest) = orig.split_once("://")?;
    let path_start = rest.find(['/', '?']).unwrap_or(rest.len());
    let path_and_query = &rest[path_start..];
    let norm_path = if path_and_query.is_empty() {
        "/"
    } else {
        path_and_query
    };
    Some(format!("ws://{authority}{norm_path}"))
}

fn rewrite_devtools_frontend_url(orig: &str, authority: &str) -> Option<String> {
    let idx = orig.find("ws=")?;
    let prefix = &orig[..idx + 3];
    let after_ws = &orig[idx + 3..];
    let end_of_param = after_ws.find('&').unwrap_or(after_ws.len());
    let ws_val = &after_ws[..end_of_param];
    let suffix = &after_ws[end_of_param..];
    let path_start = ws_val.find('/').unwrap_or(ws_val.len());
    let path_part = &ws_val[path_start..];
    Some(format!("{prefix}{authority}{path_part}{suffix}"))
}

async fn handle_ws_connection(stream: PrefixedStream<TcpStream>, state: Arc<CdpState>) {
    let captured_path = Arc::new(std::sync::Mutex::new(String::from("/")));
    let capture_clone = Arc::clone(&captured_path);

    let ws_client = match tokio_tungstenite::accept_hdr_async(
        stream,
        move |req: &WsRequest, resp: WsResponse| -> Result<WsResponse, WsHandshakeError> {
            let pq = req
                .uri()
                .path_and_query()
                .map(|v| v.as_str().to_owned())
                .unwrap_or_else(|| "/".to_owned());
            if let Ok(mut guard) = capture_clone.lock() {
                *guard = pq;
            }
            Ok(resp)
        },
    )
    .await
    {
        Ok(ws) => ws,
        Err(_) => return,
    };

    let client_path = captured_path
        .lock()
        .map(|g| g.clone())
        .unwrap_or_else(|_| "/".to_owned());
    let upstream_ws_url = state.upstream.ws_url_for_path(&client_path);
    let upstream_ws_req = match upstream_ws_url.as_str().into_client_request() {
        Ok(mut req) => {
            if let Ok(hv) = http::HeaderValue::from_str(&state.upstream.http_host_header()) {
                req.headers_mut().insert(http::header::HOST, hv);
            }
            req
        }
        Err(_) => {
            let mut client = ws_client;
            let err_frame =
                build_jsonrpc_error(None, None, -32001, "Invalid upstream CDP WebSocket request");
            let _ = client.send(Message::Text(err_frame.into())).await;
            let _ = client.close(None).await;
            return;
        }
    };

    let (ws_upstream, _resp) = match tokio_tungstenite::connect_async(upstream_ws_req).await {
        Ok(pair) => pair,
        Err(_) => {
            let mut client = ws_client;
            let err_frame = build_jsonrpc_error(
                None,
                None,
                -32001,
                "Upstream CDP WebSocket connection failed",
            );
            let _ = client.send(Message::Text(err_frame.into())).await;
            let _ = client.close(None).await;
            return;
        }
    };

    let (mut client_sink, mut client_stream) = ws_client.split();
    let (mut upstream_sink, mut upstream_stream) = ws_upstream.split();

    let (client_tx, mut client_rx) = mpsc::channel::<Message>(WS_WRITE_CHANNEL_CAPACITY);

    let client_writer = tokio::spawn(async move {
        while let Some(msg) = client_rx.recv().await {
            if client_sink.send(msg).await.is_err() {
                break;
            }
        }
        let _ = client_sink.close().await;
    });

    let conn_id = NEXT_CDP_CONN_ID.fetch_add(1, Ordering::Relaxed);
    state.hook.on_ws_connection_opened(conn_id, &client_path);
    let up_to_client_tx = client_tx.clone();
    let up_state = Arc::clone(&state);
    let upstream_to_client = tokio::spawn(async move {
        while let Some(Ok(msg)) = upstream_stream.next().await {
            let out_msg = match msg {
                Message::Text(text) => {
                    if let Some(rewritten) = up_state.hook.on_upstream_frame(conn_id, text.as_str())
                    {
                        Message::Text(rewritten.into())
                    } else {
                        Message::Text(text)
                    }
                }
                Message::Close(frame) => {
                    let _ = up_to_client_tx.send(Message::Close(frame)).await;
                    break;
                }
                other => other,
            };
            if up_to_client_tx.send(out_msg).await.is_err() {
                break;
            }
        }
    });

    while let Some(Ok(msg)) = client_stream.next().await {
        match msg {
            Message::Text(text) => {
                match evaluate_client_cdp_frame_for_conn_async(
                    conn_id,
                    text.as_str(),
                    &state.config,
                    state.hook.as_ref(),
                    state.audit.as_ref(),
                )
                .await
                {
                    CdpFrameDisposition::Forward => {
                        if upstream_sink.send(Message::Text(text)).await.is_err() {
                            break;
                        }
                    }
                    CdpFrameDisposition::Reject { error_json } => {
                        if client_tx
                            .send(Message::Text(error_json.into()))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
            Message::Binary(_) => {
                state.audit.record(AuditEvent::new(
                    AuditComponent::Cdp,
                    AuditAction::Block,
                    "cdp_binary_frame_rejected",
                ));
                let err_json = build_jsonrpc_error(
                    None,
                    None,
                    -32600,
                    "Binary CDP frames are rejected by browsesieve",
                );
                if client_tx
                    .send(Message::Text(err_json.into()))
                    .await
                    .is_err()
                {
                    break;
                }
            }
            Message::Ping(payload) => {
                if upstream_sink.send(Message::Ping(payload)).await.is_err() {
                    break;
                }
            }
            Message::Pong(payload) => {
                if upstream_sink.send(Message::Pong(payload)).await.is_err() {
                    break;
                }
            }
            Message::Close(frame) => {
                let _ = upstream_sink.send(Message::Close(frame)).await;
                break;
            }
            Message::Frame(_) => {}
        }
    }

    let _ = upstream_sink.close().await;
    drop(client_tx);
    let _ = upstream_to_client.await;
    let _ = client_writer.await;
    state.hook.on_connection_closed(conn_id);
}

/// Evaluation outcome for one client -> Chromium CDP WebSocket text frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CdpFrameDisposition {
    /// Frame passed all policy and hook checks; forward verbatim upstream.
    Forward,
    /// Frame was denied fail-closed; send `error_json` directly to client and
    /// do NOT forward upstream.
    Reject {
        /// Spec-valid JSON-RPC `{id, sessionId?, error}` payload.
        error_json: String,
    },
}

/// Evaluates a single raw client -> Chromium CDP JSON-RPC text frame fail-closed.
///
/// - Rejects malformed JSON, non-object payloads, non-string `sessionId`, and
///   invalid method names with zero panics.
/// - Enforces `cdp_gates.block_methods`, policy-controlled script methods
///   (`Runtime.evaluate`, `Runtime.callFunctionOn`,
///   `Page.addScriptToEvaluateOnNewDocument`), [`CdpHook::on_client_command`],
///   and recursive unwrapping of `Target.sendMessageToTarget`.
pub fn evaluate_client_cdp_frame(
    raw_text: &str,
    config: &PolicyConfig,
    hook: &dyn CdpHook,
    audit: &dyn AuditSink,
) -> CdpFrameDisposition {
    evaluate_client_cdp_frame_for_conn(0, raw_text, config, hook, audit)
}

/// Connection-scoped variant of [`evaluate_client_cdp_frame`] forwarding
/// `conn_id` to [`CdpHook::on_client_command_for_conn`].
pub fn evaluate_client_cdp_frame_for_conn(
    conn_id: u64,
    raw_text: &str,
    config: &PolicyConfig,
    hook: &dyn CdpHook,
    audit: &dyn AuditSink,
) -> CdpFrameDisposition {
    evaluate_cdp_frame_depth(conn_id, raw_text, config, hook, audit, 0, None, None)
}

/// Async connection-scoped variant of [`evaluate_client_cdp_frame`] invoking
/// [`CdpHook::on_client_command_async`] so optional webhook escalation can await
/// I/O without holding internal firewall locks.
pub async fn evaluate_client_cdp_frame_for_conn_async(
    conn_id: u64,
    raw_text: &str,
    config: &PolicyConfig,
    hook: &dyn CdpHook,
    audit: &dyn AuditSink,
) -> CdpFrameDisposition {
    evaluate_cdp_frame_depth_async(conn_id, raw_text, config, hook, audit, 0, None, None).await
}

struct PreparedCdpFrame {
    parsed: Value,
    id: Option<Value>,
    session_id: Option<String>,
    method: String,
    audited: bool,
    ctx: CdpCommandContext,
}

struct NestedSendMessage<'a> {
    inner_msg: &'a str,
    nested_sid: Option<&'a str>,
    nested_target_id: Option<&'a str>,
}

/// Shared pre-hook CDP JSON-RPC frame parser, syntax validator, and static
/// policy gate invoked by both sync and async frame evaluators (F-004).
fn prepare_cdp_frame(
    raw_text: &str,
    config: &PolicyConfig,
    audit: &dyn AuditSink,
    depth: usize,
    inherited_session_id: Option<&str>,
    inherited_target_id: Option<&str>,
) -> Result<PreparedCdpFrame, CdpFrameDisposition> {
    if depth >= MAX_CDP_NESTING_DEPTH {
        audit.record(AuditEvent::new(
            AuditComponent::Cdp,
            AuditAction::Block,
            "cdp_nested_depth_exceeded",
        ));
        return Err(CdpFrameDisposition::Reject {
            error_json: build_jsonrpc_error(
                None,
                inherited_session_id,
                -32000,
                "Blocked by browsesieve: CDP Target.sendMessageToTarget nesting depth exceeded",
            ),
        });
    }

    let parsed: Value = match serde_json::from_str(raw_text) {
        Ok(v) => v,
        Err(_) => {
            audit.record(AuditEvent::new(
                AuditComponent::Cdp,
                AuditAction::Block,
                "cdp_malformed_json",
            ));
            return Err(CdpFrameDisposition::Reject {
                error_json: build_jsonrpc_error(
                    None,
                    inherited_session_id,
                    -32700,
                    "Malformed CDP JSON rejected by browsesieve",
                ),
            });
        }
    };

    let Some(obj) = parsed.as_object() else {
        audit.record(AuditEvent::new(
            AuditComponent::Cdp,
            AuditAction::Block,
            "cdp_malformed_json",
        ));
        return Err(CdpFrameDisposition::Reject {
            error_json: build_jsonrpc_error(
                None,
                inherited_session_id,
                -32600,
                "Invalid CDP JSON-RPC frame: expected JSON object",
            ),
        });
    };

    let id = obj.get("id").cloned();

    let session_id: Option<String> = match obj.get("sessionId") {
        None | Some(Value::Null) => inherited_session_id.map(str::to_owned),
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => {
            audit.record(AuditEvent::new(
                AuditComponent::Cdp,
                AuditAction::Block,
                "cdp_invalid_session_id",
            ));
            return Err(CdpFrameDisposition::Reject {
                error_json: build_jsonrpc_error(
                    id,
                    inherited_session_id,
                    -32600,
                    "Invalid CDP sessionId: expected string",
                ),
            });
        }
    };

    let Some(method_str) = obj.get("method").and_then(Value::as_str) else {
        let mut ev = AuditEvent::new(
            AuditComponent::Cdp,
            AuditAction::Block,
            "cdp_invalid_method",
        );
        if let Some(ref sid) = session_id {
            ev = ev.with_session_id(sid);
        }
        audit.record(ev);
        return Err(CdpFrameDisposition::Reject {
            error_json: build_jsonrpc_error(
                id,
                session_id.as_deref(),
                -32600,
                "Invalid CDP frame: missing string method",
            ),
        });
    };

    if !is_valid_cdp_method_name(method_str) {
        let mut ev = AuditEvent::new(
            AuditComponent::Cdp,
            AuditAction::Block,
            "cdp_invalid_method",
        )
        .with_method(method_str);
        if let Some(ref sid) = session_id {
            ev = ev.with_session_id(sid);
        }
        audit.record(ev);
        return Err(CdpFrameDisposition::Reject {
            error_json: build_jsonrpc_error(
                id,
                session_id.as_deref(),
                -32600,
                &format!("Invalid CDP method name rejected by browsesieve: {method_str}"),
            ),
        });
    }

    let mut audited = false;
    match config.evaluate_cdp_method(method_str) {
        CdpMethodPolicyDecision::Deny(reason) => {
            let mut ev = AuditEvent::new(AuditComponent::Cdp, AuditAction::Block, reason)
                .with_method(method_str);
            if let Some(ref sid) = session_id {
                ev = ev.with_session_id(sid);
            }
            audit.record(ev);
            return Err(CdpFrameDisposition::Reject {
                error_json: build_jsonrpc_error(
                    id,
                    session_id.as_deref(),
                    -32000,
                    &format!("Blocked by browsesieve CDP policy: {method_str} ({reason})"),
                ),
            });
        }
        CdpMethodPolicyDecision::Audit(reason) => {
            audited = true;
            let mut ev = AuditEvent::new(AuditComponent::Cdp, AuditAction::Audit, reason)
                .with_method(method_str);
            if let Some(ref sid) = session_id {
                ev = ev.with_session_id(sid);
            }
            audit.record(ev);
        }
        CdpMethodPolicyDecision::Allow => {}
    }

    let method = method_str.to_owned();
    let params = obj.get("params").cloned();
    let ctx = CdpCommandContext {
        id: id.clone(),
        session_id: session_id.clone(),
        target_id: inherited_target_id.map(str::to_owned),
        method: method.clone(),
        params,
        nested_in_send_message: depth > 0,
    };

    Ok(PreparedCdpFrame {
        parsed,
        id,
        session_id,
        method,
        audited,
        ctx,
    })
}

/// Applies a [`HookDecision`] produced by [`CdpHook`] and emits the matching
/// audit event (shared across sync and async CDP frame evaluators).
fn apply_cdp_hook_decision(
    decision: HookDecision,
    frame: &mut PreparedCdpFrame,
    audit: &dyn AuditSink,
) -> Result<(), CdpFrameDisposition> {
    match decision {
        HookDecision::Allow => Ok(()),
        HookDecision::Audit { reason } => {
            frame.audited = true;
            let mut ev = AuditEvent::new(AuditComponent::Cdp, AuditAction::Audit, reason)
                .with_method(&frame.method);
            if let Some(ref sid) = frame.session_id {
                ev = ev.with_session_id(sid);
            }
            audit.record(ev);
            Ok(())
        }
        HookDecision::Deny { reason } => {
            let mut ev = AuditEvent::new(AuditComponent::Cdp, AuditAction::Block, &reason)
                .with_method(&frame.method);
            if let Some(ref sid) = frame.session_id {
                ev = ev.with_session_id(sid);
            }
            audit.record(ev);
            Err(CdpFrameDisposition::Reject {
                error_json: build_jsonrpc_error(
                    frame.id.clone(),
                    frame.session_id.as_deref(),
                    -32000,
                    &format!(
                        "Blocked by browsesieve CDP hook: {} ({reason})",
                        frame.method
                    ),
                ),
            })
        }
    }
}

/// Extracts and validates the inner JSON payload of `Target.sendMessageToTarget`
/// while preserving strict session non-inheritance (SEC-04).
fn extract_nested_send_message<'a>(
    frame: &'a PreparedCdpFrame,
    inherited_target_id: Option<&'a str>,
    audit: &dyn AuditSink,
) -> Result<Option<NestedSendMessage<'a>>, CdpFrameDisposition> {
    if frame.method != "Target.sendMessageToTarget" {
        return Ok(None);
    }

    let Some(params_obj) = frame
        .parsed
        .as_object()
        .and_then(|o| o.get("params"))
        .and_then(Value::as_object)
    else {
        audit.record(
            AuditEvent::new(
                AuditComponent::Cdp,
                AuditAction::Block,
                "cdp_malformed_nested_message",
            )
            .with_method(&frame.method),
        );
        return Err(CdpFrameDisposition::Reject {
            error_json: build_jsonrpc_error(
                frame.id.clone(),
                frame.session_id.as_deref(),
                -32602,
                "Invalid Target.sendMessageToTarget: missing params object",
            ),
        });
    };

    let Some(inner_msg) = params_obj.get("message").and_then(Value::as_str) else {
        audit.record(
            AuditEvent::new(
                AuditComponent::Cdp,
                AuditAction::Block,
                "cdp_malformed_nested_message",
            )
            .with_method(&frame.method),
        );
        return Err(CdpFrameDisposition::Reject {
            error_json: build_jsonrpc_error(
                frame.id.clone(),
                frame.session_id.as_deref(),
                -32602,
                "Invalid Target.sendMessageToTarget: missing params.message string",
            ),
        });
    };

    // Do NOT inherit the outer flattened `session_id` into `Target.sendMessageToTarget`:
    // when `params.sessionId` is omitted and `params.targetId` addresses another target,
    // inheriting an outer clean session would misattribute the inner command (SEC-04).
    let nested_sid = params_obj.get("sessionId").and_then(Value::as_str);
    let nested_target_id = params_obj
        .get("targetId")
        .and_then(Value::as_str)
        .or(inherited_target_id);

    Ok(Some(NestedSendMessage {
        inner_msg,
        nested_sid,
        nested_target_id,
    }))
}

fn wrap_nested_cdp_rejection(
    frame: &PreparedCdpFrame,
    inner_error_json: &str,
) -> CdpFrameDisposition {
    let inner_msg_text = serde_json::from_str::<Value>(inner_error_json)
        .ok()
        .and_then(|v| {
            v.get("error")
                .and_then(|e| e.get("message"))
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .unwrap_or_else(|| "Blocked nested Target.sendMessageToTarget payload".to_owned());
    CdpFrameDisposition::Reject {
        error_json: build_jsonrpc_error(
            frame.id.clone(),
            frame.session_id.as_deref(),
            -32000,
            &inner_msg_text,
        ),
    }
}

fn record_cdp_allow_if_needed(frame: &PreparedCdpFrame, depth: usize, audit: &dyn AuditSink) {
    if !frame.audited && depth == 0 {
        let mut ev = AuditEvent::new(AuditComponent::Cdp, AuditAction::Allow, "ok")
            .with_method(&frame.method);
        if let Some(ref sid) = frame.session_id {
            ev = ev.with_session_id(sid);
        }
        audit.record(ev);
    }
}

#[allow(clippy::too_many_arguments)]
fn evaluate_cdp_frame_depth_async<'a, 'b>(
    conn_id: u64,
    raw_text: &'b str,
    config: &'a PolicyConfig,
    hook: &'a dyn CdpHook,
    audit: &'a dyn AuditSink,
    depth: usize,
    inherited_session_id: Option<&'b str>,
    inherited_target_id: Option<&'b str>,
) -> Pin<Box<dyn Future<Output = CdpFrameDisposition> + Send + 'b>>
where
    'a: 'b,
{
    Box::pin(async move {
        let mut frame = match prepare_cdp_frame(
            raw_text,
            config,
            audit,
            depth,
            inherited_session_id,
            inherited_target_id,
        ) {
            Ok(f) => f,
            Err(reject) => return reject,
        };

        let decision = hook.on_client_command_async(conn_id, &frame.ctx).await;
        if let Err(reject) = apply_cdp_hook_decision(decision, &mut frame, audit) {
            return reject;
        }

        match extract_nested_send_message(&frame, inherited_target_id, audit) {
            Ok(Some(nested)) => {
                if let CdpFrameDisposition::Reject { error_json } = evaluate_cdp_frame_depth_async(
                    conn_id,
                    nested.inner_msg,
                    config,
                    hook,
                    audit,
                    depth + 1,
                    nested.nested_sid,
                    nested.nested_target_id,
                )
                .await
                {
                    return wrap_nested_cdp_rejection(&frame, &error_json);
                }
            }
            Ok(None) => {}
            Err(reject) => return reject,
        }

        record_cdp_allow_if_needed(&frame, depth, audit);
        CdpFrameDisposition::Forward
    })
}

#[allow(clippy::too_many_arguments)]
fn evaluate_cdp_frame_depth(
    conn_id: u64,
    raw_text: &str,
    config: &PolicyConfig,
    hook: &dyn CdpHook,
    audit: &dyn AuditSink,
    depth: usize,
    inherited_session_id: Option<&str>,
    inherited_target_id: Option<&str>,
) -> CdpFrameDisposition {
    let mut frame = match prepare_cdp_frame(
        raw_text,
        config,
        audit,
        depth,
        inherited_session_id,
        inherited_target_id,
    ) {
        Ok(f) => f,
        Err(reject) => return reject,
    };

    let decision = hook.on_client_command_for_conn(conn_id, &frame.ctx);
    if let Err(reject) = apply_cdp_hook_decision(decision, &mut frame, audit) {
        return reject;
    }

    match extract_nested_send_message(&frame, inherited_target_id, audit) {
        Ok(Some(nested)) => {
            if let CdpFrameDisposition::Reject { error_json } = evaluate_cdp_frame_depth(
                conn_id,
                nested.inner_msg,
                config,
                hook,
                audit,
                depth + 1,
                nested.nested_sid,
                nested.nested_target_id,
            ) {
                return wrap_nested_cdp_rejection(&frame, &error_json);
            }
        }
        Ok(None) => {}
        Err(reject) => return reject,
    }

    record_cdp_allow_if_needed(&frame, depth, audit);
    CdpFrameDisposition::Forward
}

/// Builds a spec-valid JSON-RPC 2.0 error reply echoing `id` (or `null`) and
/// optional flattened `sessionId`.
#[must_use]
pub fn build_jsonrpc_error(
    id: Option<Value>,
    session_id: Option<&str>,
    code: i64,
    message: &str,
) -> String {
    let mut map = serde_json::Map::new();
    map.insert("id".to_owned(), id.unwrap_or(Value::Null));
    if let Some(sid) = session_id {
        map.insert("sessionId".to_owned(), Value::String(sid.to_owned()));
    }
    map.insert(
        "error".to_owned(),
        json!({
            "code": code,
            "message": message,
        }),
    );
    Value::Object(map).to_string()
}

fn json_status_response(status: StatusCode, reason: &str) -> Response<Full<Bytes>> {
    let body = json!({
        "error": "browsesieve_cdp_error",
        "reason": reason,
    })
    .to_string();
    Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body)))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
}

fn parse_nonzero_port(raw: &str) -> Option<u16> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port: u16 = raw.parse().ok()?;
    (port != 0).then_some(port)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::MemoryAuditSink;
    use crate::config::CdpGateMode;

    // Regression caught: Default CDP gates must deny all 4 escape methods with
    // spec-valid JSON-RPC {id, sessionId?, error} replies, audit Runtime.evaluate
    // / callFunctionOn / addScript by default, and pass Fetch.enable untouched.
    #[test]
    fn evaluate_client_cdp_frame_gates_escape_methods_and_preserves_session_id() {
        let cfg = PolicyConfig::default();
        let audit = MemoryAuditSink::new();

        for method in [
            "Network.getAllCookies",
            "Storage.getCookies",
            "DOM.setFileInputFiles",
            "Browser.setDownloadBehavior",
        ] {
            let frame = json!({
                "id": 42,
                "sessionId": "OOPIF-SESSION-9",
                "method": method,
                "params": {}
            })
            .to_string();
            let disp = evaluate_client_cdp_frame(&frame, &cfg, &NoopCdpHook, &audit);
            let CdpFrameDisposition::Reject { error_json } = disp else {
                panic!("expected Reject for {method}");
            };
            let v: Value = serde_json::from_str(&error_json).expect("valid JSON-RPC");
            assert_eq!(v["id"], 42);
            assert_eq!(v["sessionId"], "OOPIF-SESSION-9");
            assert_eq!(v["error"]["code"], -32000);
        }

        // Playwright Fetch.enable passes through untouched!
        let fetch_enable = json!({
            "id": 7,
            "sessionId": "PAGE-1",
            "method": "Fetch.enable",
            "params": {"patterns": [{"urlPattern": "*"}]}
        })
        .to_string();
        assert_eq!(
            evaluate_client_cdp_frame(&fetch_enable, &cfg, &NoopCdpHook, &audit),
            CdpFrameDisposition::Forward
        );

        // Policy-controlled script methods default to audit (forwarded + audited).
        for method in [
            "Runtime.evaluate",
            "Runtime.callFunctionOn",
            "Page.addScriptToEvaluateOnNewDocument",
        ] {
            let frame = json!({"id": 9, "method": method, "params": {}}).to_string();
            assert_eq!(
                evaluate_client_cdp_frame(&frame, &cfg, &NoopCdpHook, &audit),
                CdpFrameDisposition::Forward
            );
        }
        assert!(audit
            .snapshot()
            .iter()
            .any(|e| e.action == AuditAction::Audit
                && e.method.as_deref() == Some("Runtime.evaluate")));
    }

    // Regression caught: Setting script methods to `deny` blocks them fail-closed.
    #[test]
    fn evaluate_client_cdp_frame_denies_script_methods_when_policy_is_deny() {
        let mut cfg = PolicyConfig::default();
        cfg.cdp_gates.runtime_evaluate = CdpGateMode::Deny;
        cfg.cdp_gates.add_script_on_new_document = CdpGateMode::Deny;
        let audit = MemoryAuditSink::new();

        for method in ["Runtime.evaluate", "Page.addScriptToEvaluateOnNewDocument"] {
            let frame = json!({"id": 11, "method": method}).to_string();
            assert!(matches!(
                evaluate_client_cdp_frame(&frame, &cfg, &NoopCdpHook, &audit),
                CdpFrameDisposition::Reject { .. }
            ));
        }
    }

    // Regression caught: Smuggling a blocked method or malformed JSON inside
    // Target.sendMessageToTarget must fail closed with the outer id/sessionId.
    #[test]
    fn evaluate_client_cdp_frame_unwraps_and_blocks_target_send_message_to_target() {
        let cfg = PolicyConfig::default();
        let audit = MemoryAuditSink::new();

        let inner_blocked = json!({"id": 99, "method": "Network.getAllCookies"}).to_string();
        let smuggled = json!({
            "id": 5,
            "method": "Target.sendMessageToTarget",
            "params": {
                "sessionId": "S-TAB-1",
                "message": inner_blocked
            }
        })
        .to_string();

        let disp = evaluate_client_cdp_frame(&smuggled, &cfg, &NoopCdpHook, &audit);
        let CdpFrameDisposition::Reject { error_json } = disp else {
            panic!("expected smuggled Target.sendMessageToTarget to be blocked");
        };
        let v: Value = serde_json::from_str(&error_json).unwrap();
        assert_eq!(v["id"], 5);
        assert_eq!(v["error"]["code"], -32000);

        // Malformed inner JSON must also fail closed.
        let bad_inner = json!({
            "id": 6,
            "method": "Target.sendMessageToTarget",
            "params": {"sessionId": "S-TAB-1", "message": "{not-json"}
        })
        .to_string();
        assert!(matches!(
            evaluate_client_cdp_frame(&bad_inner, &cfg, &NoopCdpHook, &audit),
            CdpFrameDisposition::Reject { .. }
        ));

        // Benign inner command is forwarded.
        let safe_inner =
            json!({"id": 100, "method": "Page.navigate", "params": {"url": "about:blank"}})
                .to_string();
        let benign = json!({
            "id": 7,
            "method": "Target.sendMessageToTarget",
            "params": {"sessionId": "S-TAB-1", "message": safe_inner}
        })
        .to_string();
        assert_eq!(
            evaluate_client_cdp_frame(&benign, &cfg, &NoopCdpHook, &audit),
            CdpFrameDisposition::Forward
        );
    }

    // Regression caught: /json/version and /json/list rewriting must point every
    // webSocketDebuggerUrl to the proxy listen address while preserving paths.
    #[test]
    fn rewrite_discovery_json_rewrites_version_and_list_and_keeps_protocol() {
        let proxy_addr: SocketAddr = "127.0.0.1:9222".parse().unwrap();

        let version_in = br#"{"Browser":"Chrome/130","webSocketDebuggerUrl":"ws://127.0.0.1:9223/devtools/browser/abc-123"}"#;
        let version_out = rewrite_discovery_json("/json/version", version_in, proxy_addr).unwrap();
        let v: Value = serde_json::from_slice(&version_out).unwrap();
        assert_eq!(
            v["webSocketDebuggerUrl"],
            "ws://127.0.0.1:9222/devtools/browser/abc-123"
        );

        let list_in = br#"[{"id":"1","webSocketDebuggerUrl":"ws://127.0.0.1:9223/devtools/page/1","devtoolsFrontendUrl":"/devtools/inspector.html?ws=127.0.0.1:9223/devtools/page/1"}]"#;
        let list_out = rewrite_discovery_json("/json/list", list_in, proxy_addr).unwrap();
        let arr: Value = serde_json::from_slice(&list_out).unwrap();
        assert_eq!(
            arr[0]["webSocketDebuggerUrl"],
            "ws://127.0.0.1:9222/devtools/page/1"
        );
        assert_eq!(
            arr[0]["devtoolsFrontendUrl"],
            "/devtools/inspector.html?ws=127.0.0.1:9222/devtools/page/1"
        );

        // /json/protocol passes through verbatim.
        let proto = br#"{"domains":[]}"#;
        assert_eq!(
            rewrite_discovery_json("/json/protocol", proto, proxy_addr).unwrap(),
            proto
        );
    }

    struct ChunkedPendingReader {
        chunks: std::collections::VecDeque<Vec<u8>>,
        yield_pending_next: bool,
        pending_polls: usize,
    }

    impl ChunkedPendingReader {
        fn new(chunks: Vec<&[u8]>) -> Self {
            Self {
                chunks: chunks.into_iter().map(|c| c.to_vec()).collect(),
                yield_pending_next: false,
                pending_polls: 0,
            }
        }
    }

    impl AsyncRead for ChunkedPendingReader {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.yield_pending_next {
                self.yield_pending_next = false;
                self.pending_polls += 1;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            let Some(mut front) = self.chunks.pop_front() else {
                return Poll::Ready(Ok(()));
            };
            let to_copy = front.len().min(buf.remaining());
            buf.put_slice(&front[..to_copy]);
            if to_copy < front.len() {
                self.chunks.push_front(front.split_off(to_copy));
            } else if !self.chunks.is_empty() {
                self.yield_pending_next = true;
            }
            Poll::Ready(Ok(()))
        }
    }

    // Regression caught: Split TCP packets must be reassembled across multiple
    // Poll::Pending boundaries by peek_http_request_kind and replayed intact by
    // PrefixedStream without dropping a single byte or relying on wall-clock sleeps.
    #[tokio::test]
    async fn prefixed_stream_handles_split_packet_websocket_upgrade_peek() {
        let part1 = b"GET /devtools/browser/1 HTTP/1.1\r\nHost: 127.0.0.1:9222\r\nUpg";
        let part2 = b"rade: websocket\r\nConnection: Upgrade\r\n\r\nTRAILING";
        let mut reader = ChunkedPendingReader::new(vec![part1, part2]);

        let (prefix, is_ws) = peek_http_request_kind(&mut reader).await.unwrap();
        assert!(
            reader.pending_polls >= 1,
            "deterministic reader must force at least one Poll::Pending across chunks"
        );
        assert!(
            is_ws,
            "split-packet upgrade headers must classify as WebSocket"
        );

        let mut prefixed = PrefixedStream::new(prefix, reader);
        let mut full = Vec::new();
        prefixed.read_to_end(&mut full).await.unwrap();

        let mut expected = Vec::new();
        expected.extend_from_slice(part1);
        expected.extend_from_slice(part2);
        assert_eq!(
            full, expected,
            "PrefixedStream must replay every byte verbatim"
        );
    }

    // Regression caught: Target.sendMessageToTarget nested to MAX_CDP_NESTING_DEPTH
    // must fail closed with cdp_nested_depth_exceeded, valid JSON-RPC error, and a
    // Block audit record, while depth MAX_CDP_NESTING_DEPTH - 1 remains permitted.
    #[test]
    fn evaluate_client_cdp_frame_blocks_excessive_target_send_message_nesting_depth() {
        let cfg = PolicyConfig::default();

        let build_nested = |levels: usize| {
            let mut msg =
                json!({"id": 999, "method": "Page.navigate", "params": {"url": "about:blank"}})
                    .to_string();
            for level in 0..levels {
                msg = json!({
                    "id": level + 1,
                    "sessionId": "S-NEST",
                    "method": "Target.sendMessageToTarget",
                    "params": {
                        "sessionId": "S-NEST",
                        "message": msg
                    }
                })
                .to_string();
            }
            msg
        };

        // At depth MAX_CDP_NESTING_DEPTH - 1, deepest recursive call runs at depth 3 (< 4) -> Forward.
        let allowed_audit = MemoryAuditSink::new();
        let at_limit = build_nested(MAX_CDP_NESTING_DEPTH - 1);
        assert_eq!(
            evaluate_client_cdp_frame(&at_limit, &cfg, &NoopCdpHook, &allowed_audit),
            CdpFrameDisposition::Forward
        );

        // At depth MAX_CDP_NESTING_DEPTH, deepest recursive call hits depth == 4 -> fail closed!
        let blocked_audit = MemoryAuditSink::new();
        let too_deep = build_nested(MAX_CDP_NESTING_DEPTH);
        let CdpFrameDisposition::Reject { error_json } =
            evaluate_client_cdp_frame(&too_deep, &cfg, &NoopCdpHook, &blocked_audit)
        else {
            panic!("expected Target.sendMessageToTarget nested to MAX_CDP_NESTING_DEPTH to fail closed");
        };
        let v: Value = serde_json::from_str(&error_json).expect("valid JSON-RPC error");
        assert_eq!(v["id"], MAX_CDP_NESTING_DEPTH);
        assert_eq!(v["sessionId"], "S-NEST");
        assert_eq!(v["error"]["code"], -32000);
        assert!(v["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("nesting depth exceeded"));
        assert!(blocked_audit.snapshot().iter().any(|e| {
            e.component == AuditComponent::Cdp
                && e.action == AuditAction::Block
                && e.reason == "cdp_nested_depth_exceeded"
        }));
    }

    // Regression caught: CdpHook::on_client_command Deny and Audit decisions must
    // be enforced on both top-level commands and nested Target.sendMessageToTarget
    // payloads, recording the hook's exact reason in the audit log.
    #[test]
    fn evaluate_client_cdp_frame_enforces_cdp_hook_deny_and_audit() {
        use std::sync::atomic::{AtomicBool, Ordering};

        struct PolicyTestCdpHook {
            saw_nested: AtomicBool,
        }

        impl CdpHook for PolicyTestCdpHook {
            fn on_client_command(&self, ctx: &CdpCommandContext) -> HookDecision {
                if ctx.nested_in_send_message {
                    self.saw_nested.store(true, Ordering::SeqCst);
                }
                match ctx.method.as_str() {
                    "Runtime.evaluate" => HookDecision::Deny {
                        reason: "m2_tainted_eval_denied".to_owned(),
                    },
                    "Page.navigate" => HookDecision::Audit {
                        reason: "m2_nav_audited".to_owned(),
                    },
                    _ => HookDecision::Allow,
                }
            }
        }

        let cfg = PolicyConfig::default();
        let hook = PolicyTestCdpHook {
            saw_nested: AtomicBool::new(false),
        };
        let audit = MemoryAuditSink::new();

        // Top-level hook denial.
        let eval_frame =
            json!({"id": 21, "sessionId": "S-1", "method": "Runtime.evaluate", "params": {}})
                .to_string();
        let CdpFrameDisposition::Reject { error_json } =
            evaluate_client_cdp_frame(&eval_frame, &cfg, &hook, &audit)
        else {
            panic!("expected CdpHook::on_client_command Deny to reject Runtime.evaluate");
        };
        let v: Value = serde_json::from_str(&error_json).unwrap();
        assert_eq!(v["id"], 21);
        assert_eq!(v["sessionId"], "S-1");
        assert!(v["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("m2_tainted_eval_denied"));

        // Nested Target.sendMessageToTarget hook denial.
        let nested_eval = json!({
            "id": 22,
            "method": "Target.sendMessageToTarget",
            "params": {
                "sessionId": "S-1",
                "message": json!({"id": 200, "method": "Runtime.evaluate"}).to_string()
            }
        })
        .to_string();
        assert!(matches!(
            evaluate_client_cdp_frame(&nested_eval, &cfg, &hook, &audit),
            CdpFrameDisposition::Reject { .. }
        ));
        assert!(
            hook.saw_nested.load(Ordering::SeqCst),
            "CdpHook must receive nested_in_send_message = true for inner commands"
        );

        // Hook Audit decision forwards while recording AuditAction::Audit.
        let nav_frame = json!({"id": 23, "method": "Page.navigate"}).to_string();
        assert_eq!(
            evaluate_client_cdp_frame(&nav_frame, &cfg, &hook, &audit),
            CdpFrameDisposition::Forward
        );

        let events = audit.snapshot();
        assert!(events
            .iter()
            .any(|e| { e.action == AuditAction::Block && e.reason == "m2_tainted_eval_denied" }));
        assert!(events
            .iter()
            .any(|e| { e.action == AuditAction::Audit && e.reason == "m2_nav_audited" }));
    }

    // Regression caught (INV-07): Non-IP non-localhost upstream CDP endpoints
    // must send Host: localhost:<port> while IP/localhost upstreams preserve
    // their authority, and 0.0.0.0/:: binds must rewrite discovery JSON using
    // --cdp-public-host or strictly validated Host headers (HTTP 400 otherwise).
    #[test]
    fn container_safe_cdp_discovery_host_header_and_authority_rewriting() {
        let docker_up = UpstreamCdp::from_url("http://chromium:9223").unwrap();
        assert_eq!(docker_up.authority(), "chromium:9223");
        assert_eq!(docker_up.http_host_header(), "localhost:9223");
        assert!(!docker_up.is_loopback());

        let ip_up = UpstreamCdp::from_url("http://127.0.0.1:9223").unwrap();
        assert_eq!(ip_up.http_host_header(), "127.0.0.1:9223");
        assert!(ip_up.is_loopback());

        let v6_up = UpstreamCdp::from_url("http://[::1]:9223").unwrap();
        assert_eq!(v6_up.http_host_header(), "[::1]:9223");
        assert!(v6_up.is_loopback());

        let lh_up = UpstreamCdp::from_url("http://localhost:9223").unwrap();
        assert_eq!(lh_up.http_host_header(), "localhost:9223");
        assert!(lh_up.is_loopback());

        // F-005: Trailing dot normalization ensures `http://localhost.:9223` is
        // classified as loopback for self-port protection.
        let lh_dot_up = UpstreamCdp::from_url("http://localhost.:9223").unwrap();
        assert_eq!(lh_dot_up.host, "localhost");
        assert!(lh_dot_up.is_loopback());
        assert_eq!(lh_dot_up.http_host_header(), "localhost:9223");
        assert!(UpstreamCdp::from_url("http://.:9223").is_err());

        assert_eq!(
            validate_public_authority("browsesieve", Some(9222)).unwrap(),
            "browsesieve:9222"
        );
        assert_eq!(
            validate_public_authority("browsesieve:19222", Some(9222)).unwrap(),
            "browsesieve:19222"
        );
        assert_eq!(
            validate_public_authority("[::1]", Some(9222)).unwrap(),
            "[::1]:9222"
        );
        assert_eq!(
            validate_public_authority("::1", Some(9222)).unwrap(),
            "[::1]:9222"
        );
        for bad in [
            "",
            "0.0.0.0:9222",
            "0.0.0.0.:9222",
            "0.0.0.0.",
            "0.1.2.3:9222",
            "0.1.2.3.:9222",
            "127.0.0.1.:9222",
            "0:9222",
            "0x0:9222",
            "0000.0.0.0:9222",
            "0177.0.0.1:9222",
            "2130706433:9222",
            "127.1:9222",
            "[::]:9222",
            "::",
            "[::ffff:0.0.0.0]:9222",
            "[::ffff:0.1.2.3]:9222",
            "::ffff:0.0.0.0",
            "[::0.1.2.3]:9222",
            "[64:ff9b::0.0.0.0]:9222",
            "[64:ff9b::0.1.2.3]:9222",
            "user@browsesieve:9222",
            "browsesieve:0",
            "browsesieve/path",
            "bad host:9222",
        ] {
            assert!(
                validate_public_authority(bad, Some(9222)).is_err(),
                "expected InvalidPublicHost for '{bad}'"
            );
        }

        let any_bind: SocketAddr = "0.0.0.0:9222".parse().unwrap();
        let empty_headers = http::HeaderMap::new();
        assert!(resolve_discovery_authority(any_bind, None, &empty_headers).is_err());

        let mut bad_headers = http::HeaderMap::new();
        bad_headers.insert(
            http::header::HOST,
            http::HeaderValue::from_static("0.0.0.0:9222"),
        );
        assert!(resolve_discovery_authority(any_bind, None, &bad_headers).is_err());

        let mut ok_headers = http::HeaderMap::new();
        ok_headers.insert(
            http::header::HOST,
            http::HeaderValue::from_static("browsesieve:9222"),
        );
        assert_eq!(
            resolve_discovery_authority(any_bind, None, &ok_headers).unwrap(),
            "browsesieve:9222"
        );
        assert_eq!(
            resolve_discovery_authority(any_bind, Some("public-cdp:9222"), &empty_headers).unwrap(),
            "public-cdp:9222"
        );

        let version_in = br#"{"Browser":"Chrome/130","webSocketDebuggerUrl":"ws://chromium:9223/devtools/browser/abc"}"#;
        let version_out =
            rewrite_discovery_json_for_authority("/json/version", version_in, "browsesieve:9222")
                .unwrap();
        let v: Value = serde_json::from_slice(&version_out).unwrap();
        assert_eq!(
            v["webSocketDebuggerUrl"],
            "ws://browsesieve:9222/devtools/browser/abc"
        );
    }

    // Regression caught: Arbitrary malformed JSON and fuzzed strings must fail
    // closed with valid JSON-RPC error objects and zero panics (INV-08).
    #[test]
    fn fuzz_malformed_cdp_json_always_fails_closed_without_panics() {
        let cfg = PolicyConfig::default();
        let audit = MemoryAuditSink::new();
        let mut rng = fastrand::Rng::with_seed(0xCD90_F022_1234);
        let alphabet = b"abcdefghijklmnopqrstuvwxyz0123456789{}[]\":,.-_ \n\t\\";

        for bad in [
            "",
            "{",
            "[]",
            "null",
            "123",
            "{\"id\":1}",
            "{\"id\":1,\"method\":\"\"}",
            "{\"id\":1,\"method\":\" Network.getAllCookies \"}",
            "{\"id\":1,\"method\":\"NoDot\"}",
            "{\"id\":1,\"sessionId\":123,\"method\":\"Page.navigate\"}",
        ] {
            let disp = evaluate_client_cdp_frame(bad, &cfg, &NoopCdpHook, &audit);
            let CdpFrameDisposition::Reject { error_json } = disp else {
                panic!("expected Reject for malformed CDP input '{bad}'");
            };
            let v: Value = serde_json::from_str(&error_json).expect("reply must be valid JSON");
            assert!(v.get("error").is_some());
        }

        for _ in 0..400 {
            let len = rng.usize(0..128);
            let s: String = (0..len)
                .map(|_| alphabet[rng.usize(0..alphabet.len())] as char)
                .collect();
            let disp = evaluate_client_cdp_frame(&s, &cfg, &NoopCdpHook, &audit);
            if let CdpFrameDisposition::Reject { error_json } = disp {
                let v: Value = serde_json::from_str(&error_json).expect("valid JSON-RPC error");
                assert!(v.get("error").is_some());
            }
        }
    }
}
