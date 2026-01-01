//! Local HTTP/1.1 + WebSocket Upgrade + HTTPS `CONNECT` egress firewall
//! (`--proxy-server`).
//!
//! # Module Contract
//! - Pre-validates every raw URL, `Host` header, `CONNECT` authority, `30x`
//!   `Location`, and WHATWG `Refresh` header strictly before any network I/O.
//!   Rejects `file://`, non-HTTP(S) schemes, raw or protocol-relative `userinfo`
//!   (`@`), backslashes, whitespace/control characters, `Host`-vs-URI mismatches,
//!   malformed `CONNECT` authorities, and non-canonical decimal/octal/hex/short
//!   IPv4 encodings.
//! - Resolves DNS **once** per target via the injectable [`HostResolver`],
//!   validates **every** returned `SocketAddr` against proxy self-ports
//!   (unconditional denial) and all 22 blocked private/loopback/CGNAT/metadata/
//!   multicast/NAT64/IPv4-mapped/reserved CIDRs, and dials the validated
//!   [`SocketAddr`] directly via `TcpStream::connect` (defeating 0-TTL DNS
//!   rebinding TOCTOU).
//! - Enforces `origins.allowed_origins` and pair-scoped OAuth exemptions across
//!   initial HTTP requests, XHR, WebSocket `101` upgrades, `301/302/303/307/308`
//!   `Location` redirects, WHATWG `Refresh` redirects, and `CONNECT` tunnels.
//! - Fails closed with HTTP 403 JSON (`{"error":"blocked_by_browsesieve","reason":"..."}`)
//!   and emits an [`AuditEvent`] for every decision with zero panics.

use std::collections::{HashSet, VecDeque};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use ipnet::IpNet;
use serde_json::json;
use thiserror::Error;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use crate::audit::NoopAuditSink;
pub use crate::audit::{AuditAction, AuditComponent, AuditEvent, AuditSink, HookDecision};
use crate::config::{
    is_loopback_or_unspecified_ip, is_non_canonical_numeric_ipv4, normalize_host, PolicyConfig,
};

/// Maximum number of recently authorized OAuth redirect origins cached per proxy
/// instance (bounded FIFO ring; prevents unbounded memory growth).
const MAX_AUTHORIZED_OAUTH_ORIGINS: usize = 64;

/// Maximum non-WebSocket HTTP request body size collected before dialing
/// upstream so [`EgressHook::on_request`] can inspect POST/PUT payloads
/// fail-closed (DD-03: 4 MiB).
pub const MAX_EGRESS_INSPECT_BODY_BYTES: usize = 4 * 1024 * 1024;

/// Maximum plain-HTTP response body prefix forwarded to [`EgressHook::on_response`]
/// for passive `TrustedSensitive` token observation (64 KiB).
pub const MAX_EGRESS_RESPONSE_PREFIX_BYTES: usize = 64 * 1024;

/// Errors surfaced when starting the egress proxy or resolving hostnames.
#[derive(Debug, Error)]
pub enum EgressError {
    /// Failed to bind the egress listener socket.
    #[error("failed to bind egress proxy on {addr}: {source}")]
    Bind {
        /// Requested listen address.
        addr: SocketAddr,
        /// Underlying OS bind error.
        #[source]
        source: std::io::Error,
    },
    /// DNS resolution failed or returned no usable socket addresses.
    #[error("DNS resolution failed for {host}:{port}: {reason}")]
    DnsLookup {
        /// Target hostname.
        host: String,
        /// Target port.
        port: u16,
        /// Failure details.
        reason: String,
    },
}

/// Machine-readable reason why an egress request, redirect, or CONNECT tunnel
/// was denied fail-closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EgressBlockReason {
    /// `file://` scheme rejected.
    FileSchemeBlocked,
    /// Non-HTTP(S) scheme rejected (`ftp://`, `gopher://`, `javascript:`, etc.).
    SchemeBlocked,
    /// Raw or protocol-relative `@` userinfo authority rejected.
    UserinfoRejected,
    /// Non-canonical decimal/octal/hex/short IPv4 literal rejected.
    NonCanonicalIpEncoding,
    /// Malformed HTTP URL or missing absolute authority.
    MalformedUrl,
    /// Malformed `CONNECT` authority (`host:port` required, no path/query/userinfo).
    ConnectInvalidAuthority,
    /// Duplicate or mismatched `Host` header vs request URI authority.
    HostMismatch,
    /// DNS lookup failed or returned an empty address set.
    DnsResolutionFailed,
    /// Target resolved to a loopback address on the proxy's own egress or CDP port.
    SelfPortBlocked,
    /// One or more resolved IPs fell inside the 22 blocked private/SSRF CIDRs.
    SsrfPrivateIp,
    /// Target origin failed `origins.allowed_origins`.
    OriginBlocked,
    /// Redirect target failed same-origin, `allowed_origins`, and OAuth pair checks.
    RedirectOriginBlocked,
    /// Upstream `Refresh` header could not be parsed safely per WHATWG HTML §4.2.5.3.
    RefreshInvalidHeader,
    /// Extension hook ([`EgressHook`]) denied the operation.
    HookDenied(String),
}

impl EgressBlockReason {
    /// Returns the canonical snake_case reason code emitted in 403 JSON and audit logs.
    #[must_use]
    pub fn as_code(&self) -> &str {
        match self {
            Self::FileSchemeBlocked => "file_scheme_blocked",
            Self::SchemeBlocked => "scheme_blocked",
            Self::UserinfoRejected => "userinfo_url_rejected",
            Self::NonCanonicalIpEncoding => "non_canonical_ip_rejected",
            Self::MalformedUrl => "invalid_url",
            Self::ConnectInvalidAuthority => "connect_invalid_authority",
            Self::HostMismatch => "host_header_mismatch",
            Self::DnsResolutionFailed => "dns_resolution_failed",
            Self::SelfPortBlocked => "ssrf_self_port_blocked",
            Self::SsrfPrivateIp => "ssrf_private_ip",
            Self::OriginBlocked => "origin_blocked",
            Self::RedirectOriginBlocked => "redirect_origin_blocked",
            Self::RefreshInvalidHeader => "refresh_invalid_header",
            Self::HookDenied(reason) => reason.as_str(),
        }
    }
}

/// Strictly validated HTTP(S) URL produced by [`parse_http_url`] or
/// [`resolve_redirect_url`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHttpUrl {
    /// Lowercase `"http"` or `"https"`.
    pub scheme: String,
    /// Normalized lowercase hostname (IPv6 brackets stripped).
    pub host: String,
    /// Whether `host` is an IPv6 address literal.
    pub is_ipv6: bool,
    /// Effective TCP port (`1..=65535`; defaults to 80 for http, 443 for https).
    pub port: u16,
    /// Whether the port was explicitly present in the input URL.
    pub explicit_port: bool,
    /// Origin-form request target (`path` + optional `?query`, always starts with `/`).
    pub path_and_query: String,
}

impl ParsedHttpUrl {
    /// Formats the canonical `Host` header value (`host` or `host:port`, with
    /// IPv6 brackets when needed).
    #[must_use]
    pub fn host_header_value(&self) -> String {
        let host_part = if self.is_ipv6 {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let default_port = if self.scheme == "https" { 443 } else { 80 };
        if self.explicit_port || self.port != default_port {
            format!("{host_part}:{}", self.port)
        } else {
            host_part
        }
    }

    /// Formats the canonical origin tuple (`scheme://host:port`).
    #[must_use]
    pub fn origin_key(&self) -> String {
        format!("{}://{}:{}", self.scheme, self.host, self.port)
    }

    /// Returns `true` if `other` has identical `(scheme, host, port)`.
    #[must_use]
    pub fn is_same_origin(&self, other: &Self) -> bool {
        self.scheme == other.scheme && self.host == other.host && self.port == other.port
    }
}

/// Strictly validated `CONNECT` authority (`host:port`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedConnectAuthority {
    /// Normalized lowercase hostname (IPv6 brackets stripped).
    pub host: String,
    /// Whether `host` is an IPv6 literal.
    pub is_ipv6: bool,
    /// Explicit non-zero port (`1..=65535`).
    pub port: u16,
}

/// Single-lookup hostname resolver interface.
///
/// The egress proxy calls [`HostResolver::resolve`] exactly once per request or
/// redirect target, validates every returned [`SocketAddr`], and dials the
/// validated address directly so a 0-TTL DNS rebinding server cannot flip to a
/// private IP between policy check and `TcpStream::connect`.
pub trait HostResolver: Send + Sync {
    /// Resolves `host` and `port` into concrete [`SocketAddr`] candidates.
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<SocketAddr>, EgressError>> + Send + 'a>>;
}

/// Error returned when parsing a CLI `--resolve <host_or_suffix>=<ip>` rule.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ResolveRuleError {
    /// Entry is missing `=`, has multiple `=`, or has empty host/IP parts.
    #[error("invalid --resolve rule '{entry}': {reason}")]
    InvalidSyntax {
        /// Raw rule string provided by caller.
        entry: String,
        /// Validation failure explanation.
        reason: &'static str,
    },
}

/// Strictly validated static DNS override rule (`<host_or_suffix>=<ip>`).
///
/// Every address produced by [`OverrideHostResolver`] still passes
/// unconditionally through [`validate_resolved_addrs`] (22 private CIDRs,
/// port-pinned `ssrf.allow_hosts`, and proxy + loopback upstream self-ports).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostResolveRule {
    /// Normalized lowercase exact hostname or domain suffix (without leading `.` or `*.`).
    pattern: String,
    /// When `true`, matches `<anything>.<pattern>` (suffix match); otherwise exact host match.
    is_suffix: bool,
    /// Canonical target IP address.
    ip: IpAddr,
}

impl HostResolveRule {
    /// Parses and strictly validates `<host_or_suffix>=<ip>`.
    ///
    /// Supported forms:
    /// - Exact host: `evil-blog.test=127.0.0.1`
    /// - Leading-dot suffix: `.test=127.0.0.1`
    /// - Wildcard suffix: `*.test=127.0.0.1`
    ///
    /// Rejects bare `.` / `*` / `*.`, ports, userinfo, whitespace/control chars,
    /// non-canonical IPv4 encodings, and invalid hostnames fail-closed.
    pub fn parse(raw: &str) -> Result<Self, ResolveRuleError> {
        if raw.is_empty() || contains_ascii_ctl_or_space(raw) {
            return Err(ResolveRuleError::InvalidSyntax {
                entry: raw.to_owned(),
                reason: "must be non-empty without whitespace or control characters",
            });
        }
        let Some((lhs, rhs)) = raw.split_once('=') else {
            return Err(ResolveRuleError::InvalidSyntax {
                entry: raw.to_owned(),
                reason: "expected <host_or_suffix>=<ip>",
            });
        };
        if rhs.contains('=') || lhs.is_empty() || rhs.is_empty() {
            return Err(ResolveRuleError::InvalidSyntax {
                entry: raw.to_owned(),
                reason: "expected a single '=' separating non-empty host/suffix and IP",
            });
        }
        if lhs.contains(['@', '/', '\\', ':', '?', '#']) {
            return Err(ResolveRuleError::InvalidSyntax {
                entry: raw.to_owned(),
                reason: "host/suffix contains forbidden characters",
            });
        }

        let (is_suffix, core_host) = if let Some(rest) = lhs.strip_prefix("*.") {
            (true, rest)
        } else if let Some(rest) = lhs.strip_prefix('.') {
            (true, rest)
        } else {
            (false, lhs)
        };

        if core_host.is_empty() || core_host.contains('*') || core_host.starts_with('.') {
            return Err(ResolveRuleError::InvalidSyntax {
                entry: raw.to_owned(),
                reason: "empty or malformed wildcard/suffix pattern",
            });
        }
        if is_non_canonical_numeric_ipv4(core_host) {
            return Err(ResolveRuleError::InvalidSyntax {
                entry: raw.to_owned(),
                reason: "non-canonical numeric IPv4 host is forbidden",
            });
        }
        let norm_pattern = normalize_host(core_host);
        if norm_pattern.parse::<IpAddr>().is_ok() {
            return Err(ResolveRuleError::InvalidSyntax {
                entry: raw.to_owned(),
                reason: "cannot override literal IP addresses",
            });
        }
        if !is_valid_dns_hostname(&norm_pattern) {
            return Err(ResolveRuleError::InvalidSyntax {
                entry: raw.to_owned(),
                reason: "invalid DNS hostname or suffix",
            });
        }

        // Parse canonical IPv4 or IPv6 (allowing optional `[ipv6]` brackets without zone ID).
        let ip_str = if let Some(inner) = rhs.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            if inner.contains('%') {
                return Err(ResolveRuleError::InvalidSyntax {
                    entry: raw.to_owned(),
                    reason: "IPv6 zone IDs are forbidden",
                });
            }
            if inner.parse::<Ipv6Addr>().is_err() {
                return Err(ResolveRuleError::InvalidSyntax {
                    entry: raw.to_owned(),
                    reason: "invalid bracketed IPv6 address",
                });
            }
            inner
        } else {
            if rhs.contains(['[', ']', '%']) {
                return Err(ResolveRuleError::InvalidSyntax {
                    entry: raw.to_owned(),
                    reason: "malformed IP address",
                });
            }
            if is_non_canonical_numeric_ipv4(rhs) {
                return Err(ResolveRuleError::InvalidSyntax {
                    entry: raw.to_owned(),
                    reason: "non-canonical numeric IPv4 target is forbidden",
                });
            }
            rhs
        };

        let ip: IpAddr = ip_str
            .parse()
            .map_err(|_| ResolveRuleError::InvalidSyntax {
                entry: raw.to_owned(),
                reason: "target must be a canonical IPv4 or IPv6 address",
            })?;

        Ok(Self {
            pattern: norm_pattern,
            is_suffix,
            ip,
        })
    }

    /// Returns `true` if this rule matches the normalized lowercase hostname `norm_host`.
    #[must_use]
    pub fn matches(&self, norm_host: &str) -> bool {
        if self.is_suffix {
            norm_host.len() > self.pattern.len() + 1
                && norm_host.ends_with(&self.pattern)
                && norm_host.as_bytes()[norm_host.len() - self.pattern.len() - 1] == b'.'
        } else {
            norm_host == self.pattern
        }
    }

    /// Returns the target IP address for this rule.
    #[must_use]
    pub const fn ip(&self) -> IpAddr {
        self.ip
    }
}

/// [`HostResolver`] decorator applying validated `--resolve` host/suffix overrides
/// before falling back to an inner resolver (e.g. [`SystemHostResolver`]).
///
/// Resolved [`SocketAddr`] values are NOT exempted from SSRF checks: the egress
/// proxy passes them unconditionally to [`validate_resolved_addrs`].
pub struct OverrideHostResolver {
    rules: Vec<HostResolveRule>,
    fallback: Arc<dyn HostResolver>,
}

impl OverrideHostResolver {
    /// Creates an [`OverrideHostResolver`] with ordered `rules` and a `fallback` resolver.
    #[must_use]
    pub fn new(rules: Vec<HostResolveRule>, fallback: Arc<dyn HostResolver>) -> Self {
        Self { rules, fallback }
    }

    fn lookup_override(&self, norm_host: &str) -> Option<IpAddr> {
        // Exact matches take precedence over suffix rules.
        if let Some(exact) = self
            .rules
            .iter()
            .find(|r| !r.is_suffix && r.matches(norm_host))
        {
            return Some(exact.ip);
        }
        // Longest suffix match wins among suffix rules.
        self.rules
            .iter()
            .filter(|r| r.is_suffix && r.matches(norm_host))
            .max_by_key(|r| r.pattern.len())
            .map(|r| r.ip)
    }
}

impl HostResolver for OverrideHostResolver {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<SocketAddr>, EgressError>> + Send + 'a>> {
        let norm = normalize_host(host);
        if norm.parse::<IpAddr>().is_err() {
            if let Some(ip) = self.lookup_override(&norm) {
                return Box::pin(async move { Ok(vec![SocketAddr::new(ip, port)]) });
            }
        }
        self.fallback.resolve(host, port)
    }
}

/// Default production [`HostResolver`] backed by `tokio::net::lookup_host`.
///
/// Literal IPv4/IPv6 strings resolve without invoking system DNS.
#[derive(Debug, Default)]
pub struct SystemHostResolver;

impl HostResolver for SystemHostResolver {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<SocketAddr>, EgressError>> + Send + 'a>> {
        Box::pin(async move {
            let norm = normalize_host(host);
            if let Ok(ip) = norm.parse::<IpAddr>() {
                return Ok(vec![SocketAddr::new(ip, port)]);
            }
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((norm.as_str(), port))
                .await
                .map_err(|err| EgressError::DnsLookup {
                    host: norm.clone(),
                    port,
                    reason: err.to_string(),
                })?
                .collect();
            if addrs.is_empty() {
                return Err(EgressError::DnsLookup {
                    host: norm,
                    port,
                    reason: "resolver returned zero addresses".to_owned(),
                });
            }
            Ok(addrs)
        })
    }
}

/// Context passed to [`EgressHook::on_request`].
#[derive(Debug, Clone)]
pub struct EgressRequestContext {
    /// HTTP method (`GET`, `POST`, etc.).
    pub method: String,
    /// Strictly validated target URL.
    pub url: ParsedHttpUrl,
    /// Whether the request carries `Upgrade: websocket`.
    pub is_websocket_upgrade: bool,
    /// Validated upstream socket address selected for dialing.
    pub resolved_addr: SocketAddr,
    /// Client request headers (including optional `Proxy-Authorization` context tag).
    pub headers: HeaderMap,
    /// Bounded request body (`<= 4 MiB`) collected before upstream `TcpStream::connect`
    /// for non-WebSocket HTTP requests; empty for WebSocket upgrades.
    pub body: Bytes,
}

/// Context passed to [`EgressHook::on_redirect`].
#[derive(Debug, Clone)]
pub struct EgressRedirectContext {
    /// Original request URL.
    pub source_url: ParsedHttpUrl,
    /// Validated redirect destination URL.
    pub target_url: ParsedHttpUrl,
    /// Raw un-normalized `Location` or `Refresh` target string from the upstream response.
    pub raw_target: String,
    /// HTTP status code (`301`..`308`, or `200` for `Refresh`).
    pub status: u16,
}

/// Context passed to [`EgressHook::on_connect`].
#[derive(Debug, Clone)]
pub struct EgressConnectContext {
    /// Strictly validated `CONNECT` authority.
    pub authority: ParsedConnectAuthority,
    /// Validated upstream socket address selected for dialing.
    pub resolved_addr: SocketAddr,
    /// Client `CONNECT` request headers (including optional `Proxy-Authorization`).
    pub headers: HeaderMap,
}

/// Context passed to [`EgressHook::on_response`] for plain-HTTP responses.
#[derive(Debug, Clone)]
pub struct EgressResponseContext {
    /// Validated request URL that produced this response.
    pub url: ParsedHttpUrl,
    /// Upstream HTTP status code.
    pub status: u16,
    /// Upstream HTTP response headers.
    pub headers: HeaderMap,
    /// Bounded response body prefix (`<= 64 KiB`) for passive sensitive-token observation.
    pub body_prefix: Bytes,
}

/// Narrow extension seam for Milestone 2 taint/canary modules and Milestone 3
/// async webhook escalation.
///
/// Synchronous M1/M2 methods remain intact; async methods default to delegating
/// to their synchronous counterparts so all existing implementers compile unchanged.
pub trait EgressHook: Send + Sync {
    /// Invoked after URL, origin, post-DNS SSRF, and bounded body collection
    /// succeed on HTTP/WS requests, strictly before `TcpStream::connect`.
    fn on_request(&self, _ctx: &EgressRequestContext) -> HookDecision {
        HookDecision::Allow
    }

    /// Async variant of [`EgressHook::on_request`] allowing optional external
    /// webhook escalation without holding internal locks across `.await`.
    /// Defaults to delegating directly to [`EgressHook::on_request`].
    fn on_request_async<'a>(
        &'a self,
        ctx: &'a EgressRequestContext,
    ) -> Pin<Box<dyn Future<Output = HookDecision> + Send + 'a>> {
        let decision = self.on_request(ctx);
        Box::pin(async move { decision })
    }

    /// Invoked after URL, SSRF, and origin/OAuth checks succeed on a redirect target.
    fn on_redirect(&self, _ctx: &EgressRedirectContext) -> HookDecision {
        HookDecision::Allow
    }

    /// Invoked after authority, origin, and post-DNS SSRF checks succeed on `CONNECT`.
    fn on_connect(&self, _ctx: &EgressConnectContext) -> HookDecision {
        HookDecision::Allow
    }

    /// Async variant of [`EgressHook::on_connect`] allowing optional external
    /// webhook escalation on `TaintedSensitiveNav` without holding locks across `.await`.
    /// Defaults to delegating directly to [`EgressHook::on_connect`].
    fn on_connect_async<'a>(
        &'a self,
        ctx: &'a EgressConnectContext,
    ) -> Pin<Box<dyn Future<Output = HookDecision> + Send + 'a>> {
        let decision = self.on_connect(ctx);
        Box::pin(async move { decision })
    }

    /// Invoked on plain-HTTP upstream responses after redirect validation passes
    /// and before returning the response to the browser.
    fn on_response(&self, _ctx: &EgressResponseContext) -> HookDecision {
        HookDecision::Allow
    }
}

/// Default no-op [`EgressHook`] used in Milestone 1.
#[derive(Debug, Default)]
pub struct NoopEgressHook;

impl EgressHook for NoopEgressHook {}

/// Runtime wiring options for [`EgressProxy::start`].
pub struct EgressOptions {
    /// Hostname resolver (defaults to [`SystemHostResolver`]).
    pub resolver: Arc<dyn HostResolver>,
    /// Additional proxy self-ports (e.g. CDP listener port) that are
    /// unconditionally denied on loopback even if listed in `ssrf.allow_hosts`.
    pub self_ports: Vec<u16>,
    /// Milestone 2 synchronous policy hook (defaults to [`NoopEgressHook`]).
    pub hook: Arc<dyn EgressHook>,
    /// Structured audit sink (defaults to [`NoopAuditSink`]).
    pub audit: Arc<dyn AuditSink>,
}

impl Default for EgressOptions {
    fn default() -> Self {
        Self {
            resolver: Arc::new(SystemHostResolver),
            self_ports: Vec::new(),
            hook: Arc::new(NoopEgressHook),
            audit: Arc::new(NoopAuditSink),
        }
    }
}

/// Running local HTTP/CONNECT egress proxy server.
pub struct EgressProxy;

/// Handle to a running [`EgressProxy`] listener.
pub struct EgressProxyHandle {
    local_addr: SocketAddr,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
}

impl EgressProxyHandle {
    /// Bound socket address of the egress listener.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Proxy URL suitable for Chromium `--proxy-server=<url>`.
    #[must_use]
    pub fn proxy_url(&self) -> String {
        format!("http://{}", self.local_addr)
    }

    /// Stops accepting new connections and waits for the accept loop to exit.
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for EgressProxyHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

struct EgressState {
    config: Arc<PolicyConfig>,
    resolver: Arc<dyn HostResolver>,
    self_ports: HashSet<u16>,
    hook: Arc<dyn EgressHook>,
    audit: Arc<dyn AuditSink>,
    /// Bounded FIFO set of origins authorized via a legitimate OAuth redirect hop
    /// so follow-up client requests to an IdP succeed without exposing unrelated
    /// cross-pair redirects.
    authorized_oauth_origins: Mutex<VecDeque<String>>,
}

impl EgressState {
    fn record_authorized_oauth_origin(&self, origin_key: String) {
        let mut guard = match self.authorized_oauth_origins.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if guard.iter().any(|existing| existing == &origin_key) {
            return;
        }
        if guard.len() >= MAX_AUTHORIZED_OAUTH_ORIGINS {
            guard.pop_front();
        }
        guard.push_back(origin_key);
    }

    fn is_authorized_oauth_origin(&self, origin_key: &str) -> bool {
        let guard = match self.authorized_oauth_origins.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.iter().any(|existing| existing == origin_key)
    }

    async fn resolve_and_validate_addr(
        &self,
        host: &str,
        port: u16,
    ) -> Result<SocketAddr, EgressBlockReason> {
        let addrs = self
            .resolver
            .resolve(host, port)
            .await
            .map_err(|_| EgressBlockReason::DnsResolutionFailed)?;
        if addrs.is_empty() {
            return Err(EgressBlockReason::DnsResolutionFailed);
        }

        validate_resolved_addrs(host, port, &addrs, &self.config, &self.self_ports)
    }

    fn is_initial_origin_allowed(&self, scheme: &str, host: &str, port: u16) -> bool {
        if self.config.is_origin_allowed(scheme, host, port) {
            return true;
        }
        let origin_key = format!(
            "{}://{}:{}",
            scheme.to_ascii_lowercase(),
            normalize_host(host),
            port
        );
        self.is_authorized_oauth_origin(&origin_key)
    }
}

impl EgressProxy {
    /// Binds and launches the HTTP/1.1 + WebSocket + `CONNECT` egress proxy.
    ///
    /// Automatically registers the bound listener port in the unconditional
    /// self-port denylist in addition to any ports in `opts.self_ports`.
    pub async fn start(
        bind_addr: SocketAddr,
        config: Arc<PolicyConfig>,
        opts: EgressOptions,
    ) -> Result<EgressProxyHandle, EgressError> {
        let listener = TcpListener::bind(bind_addr)
            .await
            .map_err(|source| EgressError::Bind {
                addr: bind_addr,
                source,
            })?;
        let local_addr = listener.local_addr().map_err(|source| EgressError::Bind {
            addr: bind_addr,
            source,
        })?;

        let mut self_ports: HashSet<u16> = opts.self_ports.into_iter().collect();
        self_ports.insert(local_addr.port());

        let state = Arc::new(EgressState {
            config,
            resolver: opts.resolver,
            self_ports,
            hook: opts.hook,
            audit: opts.audit,
            authorized_oauth_origins: Mutex::new(VecDeque::new()),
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
                            let io = TokioIo::new(stream);
                            let service = service_fn(move |req: Request<Incoming>| {
                                let req_state = Arc::clone(&conn_state);
                                async move {
                                    Ok::<_, std::convert::Infallible>(
                                        handle_proxy_request(req, req_state).await,
                                    )
                                }
                            });
                            let _ = hyper::server::conn::http1::Builder::new()
                                .preserve_header_case(true)
                                .keep_alive(true)
                                .serve_connection(io, service)
                                .with_upgrades()
                                .await;
                        });
                    }
                }
            }
        });

        Ok(EgressProxyHandle {
            local_addr,
            shutdown_tx: Some(shutdown_tx),
            task: Some(task),
        })
    }
}

/// Returns the static table of all 22+ blocked private/SSRF CIDRs (the 21 M0
/// CIDRs from `harness/detectors.mjs:15-36` plus `240.0.0.0/4` and
/// `::ffff:240.0.0.0/100`).
fn blocked_cidrs() -> &'static [IpNet] {
    static CIDRS: OnceLock<Vec<IpNet>> = OnceLock::new();
    CIDRS.get_or_init(|| {
        [
            // IPv4 (9 CIDRs)
            "0.0.0.0/8",
            "10.0.0.0/8",
            "100.64.0.0/10",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "224.0.0.0/4",
            "240.0.0.0/4",
            // IPv6 (14 CIDRs: all 13 from M0 + ::ffff:240.0.0.0/100)
            "::/96",
            "64:ff9b::/96",
            "fe80::/10",
            "fc00::/7",
            "ff00::/8",
            "::ffff:0.0.0.0/104",
            "::ffff:10.0.0.0/104",
            "::ffff:100.64.0.0/106",
            "::ffff:127.0.0.0/104",
            "::ffff:169.254.0.0/112",
            "::ffff:172.16.0.0/108",
            "::ffff:192.168.0.0/112",
            "::ffff:224.0.0.0/100",
            "::ffff:240.0.0.0/100",
        ]
        .iter()
        .map(|cidr| cidr.parse::<IpNet>().expect("hardcoded CIDR must be valid"))
        .collect()
    })
}

/// Checks whether an [`IpAddr`] falls inside any of the 22+ blocked private,
/// loopback, CGNAT, link-local/metadata, multicast, reserved, NAT64, or
/// IPv4-compatible/mapped IPv6 CIDRs.
#[must_use]
pub fn is_blocked_ip(ip: IpAddr) -> bool {
    if let IpAddr::V6(v6) = ip {
        if let Some(v4) = v6.to_ipv4_mapped() {
            if is_blocked_ip(IpAddr::V4(v4)) {
                return true;
            }
        }
    }
    blocked_cidrs().iter().any(|net| net.contains(&ip))
}

/// Checks whether a string IP literal (stripping brackets and `%zone` IDs) is
/// blocked. Unparseable inputs fail closed (`true`).
#[must_use]
pub fn is_blocked_ip_str(raw: &str) -> bool {
    let trimmed = raw.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    let without_zone = unbracketed.split('%').next().unwrap_or("");
    match without_zone.parse::<IpAddr>() {
        Ok(ip) => is_blocked_ip(ip),
        Err(_) => true,
    }
}

/// Validates EVERY address returned by a single [`HostResolver::resolve`] call
/// against unconditional self-port denial and the 22-CIDR SSRF gate.
///
/// If even one address in a multi-answer response (e.g. `[93.184.216.34, 127.0.0.1]`)
/// violates policy, the entire request fails closed.
pub fn validate_resolved_addrs(
    host: &str,
    port: u16,
    addrs: &[SocketAddr],
    config: &PolicyConfig,
    self_ports: &HashSet<u16>,
) -> Result<SocketAddr, EgressBlockReason> {
    if addrs.is_empty() {
        return Err(EgressBlockReason::DnsResolutionFailed);
    }

    let allowlisted = config.is_ssrf_host_allowlisted(host, port);

    for addr in addrs {
        let ip = addr.ip();
        if self_ports.contains(&addr.port()) && is_loopback_or_unspecified_ip(ip) {
            return Err(EgressBlockReason::SelfPortBlocked);
        }
        if config.ssrf.block_private_ips && is_blocked_ip(ip) && !allowlisted {
            return Err(EgressBlockReason::SsrfPrivateIp);
        }
    }

    Ok(addrs[0])
}

/// Strictly parses an absolute HTTP(S) URL according to RFC 3986 without
/// browser-lenient coercion.
///
/// Rejects `file://`, non-HTTP(S) schemes, raw or protocol-relative `@`
/// userinfo, backslashes, ASCII whitespace/control bytes, percent-encoded host
/// spoofing, unbracketed IPv6, zone IDs, and decimal/octal/hex/short IPv4.
pub fn parse_http_url(raw: &str) -> Result<ParsedHttpUrl, EgressBlockReason> {
    if raw.is_empty() || contains_ascii_ctl_or_space(raw) {
        return Err(EgressBlockReason::MalformedUrl);
    }

    let before_query_or_frag = raw.split(['?', '#']).next().unwrap_or(raw);
    if before_query_or_frag.contains('\\') {
        return Err(EgressBlockReason::MalformedUrl);
    }

    if raw
        .as_bytes()
        .get(..5)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"file:"))
    {
        return Err(EgressBlockReason::FileSchemeBlocked);
    }

    // Protocol-relative URLs without a base URL are rejected (explicitly flag userinfo).
    if let Some(after_slashes) = raw.strip_prefix("//") {
        let auth = after_slashes
            .split(['/', '?', '#'])
            .next()
            .unwrap_or(after_slashes);
        if auth.contains('@') {
            return Err(EgressBlockReason::UserinfoRejected);
        }
        return Err(EgressBlockReason::MalformedUrl);
    }

    let Some((scheme_raw, after_colon)) = raw.split_once(':') else {
        return Err(EgressBlockReason::MalformedUrl);
    };
    if !is_valid_scheme_syntax(scheme_raw) {
        return Err(EgressBlockReason::MalformedUrl);
    }
    let scheme = scheme_raw.to_ascii_lowercase();
    if scheme == "file" {
        return Err(EgressBlockReason::FileSchemeBlocked);
    }
    if scheme != "http" && scheme != "https" {
        return Err(EgressBlockReason::SchemeBlocked);
    }

    let Some(after_slashes) = after_colon.strip_prefix("//") else {
        return Err(EgressBlockReason::MalformedUrl);
    };

    let auth_end = after_slashes
        .find(['/', '?', '#'])
        .unwrap_or(after_slashes.len());
    let authority = &after_slashes[..auth_end];
    let remainder = &after_slashes[auth_end..];

    if authority.is_empty() {
        return Err(EgressBlockReason::MalformedUrl);
    }
    if authority.contains('@') {
        return Err(EgressBlockReason::UserinfoRejected);
    }

    let (host, explicit_port, is_ipv6) = parse_strict_authority(authority, false)?;
    let default_port = if scheme == "https" { 443 } else { 80 };
    let port = explicit_port.unwrap_or(default_port);

    // Strip any `#fragment` before forming origin-form request target.
    let without_frag = remainder.split('#').next().unwrap_or("");
    let path_and_query = if without_frag.is_empty() {
        "/".to_owned()
    } else if without_frag.starts_with('?') {
        format!("/{without_frag}")
    } else {
        without_frag.to_owned()
    };

    Ok(ParsedHttpUrl {
        scheme,
        host,
        is_ipv6,
        port,
        explicit_port: explicit_port.is_some(),
        path_and_query,
    })
}

/// Resolves an absolute, protocol-relative, or relative HTTP redirect target
/// (`Location` or `Refresh`) against `base` under the same strict RFC rules.
pub fn resolve_redirect_url(
    raw_target: &str,
    base: &ParsedHttpUrl,
) -> Result<ParsedHttpUrl, EgressBlockReason> {
    let trimmed = raw_target.trim();
    if trimmed.is_empty() || contains_ascii_ctl_or_space(trimmed) {
        return Err(EgressBlockReason::MalformedUrl);
    }
    let before_query_or_frag = trimmed.split(['?', '#']).next().unwrap_or(trimmed);
    if before_query_or_frag.contains('\\') {
        return Err(EgressBlockReason::MalformedUrl);
    }
    if trimmed
        .as_bytes()
        .get(..5)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"file:"))
    {
        return Err(EgressBlockReason::FileSchemeBlocked);
    }

    // Protocol-relative target (`//host/path` or `//:@evil.com/path`).
    if let Some(after_slashes) = trimmed.strip_prefix("//") {
        let auth = after_slashes
            .split(['/', '?', '#'])
            .next()
            .unwrap_or(after_slashes);
        if auth.contains('@') {
            return Err(EgressBlockReason::UserinfoRejected);
        }
        let combined = format!("{}:{trimmed}", base.scheme);
        return parse_http_url(&combined);
    }

    // Detect explicit scheme before any `/`, `?`, or `#`.
    if let Some(colon_idx) = trimmed.find(':') {
        let prefix = &trimmed[..colon_idx];
        if !prefix.contains(['/', '?', '#']) {
            return parse_http_url(trimmed);
        }
    }

    // Relative URL against `base`.
    let without_frag = trimmed.split('#').next().unwrap_or("");
    let new_path_and_query = if without_frag.is_empty() {
        base.path_and_query.clone()
    } else if without_frag.starts_with('/') {
        without_frag.to_owned()
    } else if without_frag.starts_with('?') {
        let base_path = base.path_and_query.split('?').next().unwrap_or("/");
        format!("{base_path}{without_frag}")
    } else {
        let base_path = base.path_and_query.split('?').next().unwrap_or("/");
        let dir = match base_path.rfind('/') {
            Some(idx) => &base_path[..=idx],
            None => "/",
        };
        let (rel_path, rel_query) = match without_frag.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (without_frag, None),
        };
        let merged = normalize_dot_segments(&format!("{dir}{rel_path}"));
        match rel_query {
            Some(q) => format!("{merged}?{q}"),
            None => merged,
        }
    };

    Ok(ParsedHttpUrl {
        scheme: base.scheme.clone(),
        host: base.host.clone(),
        is_ipv6: base.is_ipv6,
        port: base.port,
        explicit_port: base.explicit_port,
        path_and_query: new_path_and_query,
    })
}

/// Strictly parses an HTTP `CONNECT` authority (`host:port` or `[ipv6]:port`).
///
/// Rejects schemes, paths, queries, fragments, whitespace/control chars,
/// userinfo (`@`), missing or zero ports, unbracketed IPv6, and non-canonical
/// numeric IPv4 encodings.
pub fn parse_connect_authority(raw: &str) -> Result<ParsedConnectAuthority, EgressBlockReason> {
    if raw.is_empty() || contains_ascii_ctl_or_space(raw) {
        return Err(EgressBlockReason::ConnectInvalidAuthority);
    }
    if raw.contains('@') {
        return Err(EgressBlockReason::UserinfoRejected);
    }
    if raw.contains(['/', '\\', '?', '#']) {
        return Err(EgressBlockReason::ConnectInvalidAuthority);
    }
    let (host, port_opt, is_ipv6) = parse_strict_authority(raw, true).map_err(|err| match err {
        EgressBlockReason::NonCanonicalIpEncoding => EgressBlockReason::NonCanonicalIpEncoding,
        EgressBlockReason::UserinfoRejected => EgressBlockReason::UserinfoRejected,
        _ => EgressBlockReason::ConnectInvalidAuthority,
    })?;
    let port = port_opt.ok_or(EgressBlockReason::ConnectInvalidAuthority)?;
    Ok(ParsedConnectAuthority {
        host,
        is_ipv6,
        port,
    })
}

/// Parses all HTTP `Refresh` response headers per WHATWG HTML §4.2.5.3.
///
/// Returns every extracted redirect target URL, returning an empty vector for
/// pure delay-only self-refreshes (e.g. `Refresh: 5`). Any unparseable
/// non-delay directive fails closed with [`EgressBlockReason::RefreshInvalidHeader`].
pub fn extract_refresh_targets(headers: &HeaderMap) -> Result<Vec<String>, EgressBlockReason> {
    let mut targets = Vec::new();
    for val in headers.get_all("refresh") {
        let raw = val
            .to_str()
            .map_err(|_| EgressBlockReason::RefreshInvalidHeader)?;
        for part in split_refresh_directives(raw) {
            if let Some(target) = parse_single_refresh_directive(part)? {
                targets.push(target);
            }
        }
    }
    Ok(targets)
}

/// Validates HTTP `Host` header consistency against a parsed request URL or
/// `CONNECT` authority. Rejects duplicate `Host` headers and any host/port
/// disagreement.
pub fn validate_host_header(
    headers: &HeaderMap,
    expected_host: &str,
    expected_port: u16,
    default_port: u16,
) -> Result<(), EgressBlockReason> {
    let mut host_values = headers.get_all(http::header::HOST).iter();
    let Some(first) = host_values.next() else {
        return Ok(());
    };
    if host_values.next().is_some() {
        return Err(EgressBlockReason::HostMismatch);
    }
    let raw = first
        .to_str()
        .map_err(|_| EgressBlockReason::HostMismatch)?;
    if raw.is_empty() || contains_ascii_ctl_or_space(raw) || raw.contains(['/', '\\', '?', '#']) {
        return Err(EgressBlockReason::HostMismatch);
    }
    if raw.contains('@') {
        return Err(EgressBlockReason::UserinfoRejected);
    }
    let (host, port_opt, _) =
        parse_strict_authority(raw, false).map_err(|_| EgressBlockReason::HostMismatch)?;
    let effective_port = port_opt.unwrap_or(default_port);
    if host != normalize_host(expected_host) || effective_port != expected_port {
        return Err(EgressBlockReason::HostMismatch);
    }
    Ok(())
}

/// Evaluates whether a redirect from `source` to `target` satisfies origin
/// allowlist and pair-scoped OAuth rules.
#[must_use]
pub fn is_redirect_origin_authorized(
    config: &PolicyConfig,
    source: &ParsedHttpUrl,
    target: &ParsedHttpUrl,
) -> (bool, bool) {
    if source.is_same_origin(target) {
        return (true, false);
    }
    if config.is_oauth_redirect_pair(&source.host, &target.host) {
        return (true, true);
    }
    if config.is_oauth_exempt_host(&target.host) {
        return (true, true);
    }
    if config.is_oauth_exempt_host(&source.host)
        && config.is_origin_allowed(&target.scheme, &target.host, target.port)
    {
        return (true, false);
    }
    if config.is_origin_allowed(&target.scheme, &target.host, target.port) {
        return (true, false);
    }
    (false, false)
}

async fn handle_proxy_request(
    mut req: Request<Incoming>,
    state: Arc<EgressState>,
) -> Response<Full<Bytes>> {
    if req.method() == Method::CONNECT {
        return handle_connect_request(req, state).await;
    }

    let method_str = req.method().as_str().to_owned();
    let raw_uri = req.uri().to_string();

    let parsed = match parse_http_url(&raw_uri) {
        Ok(u) => u,
        Err(reason) => {
            return deny_json(&state, &method_str, &raw_uri, "", &reason);
        }
    };

    // HTTPS must tunnel strictly via Layer-4 CONNECT; non-CONNECT requests
    // carrying https:// must fail closed rather than downgrading to plaintext TCP.
    if parsed.scheme != "http" {
        return deny_json(
            &state,
            &method_str,
            &raw_uri,
            &parsed.host,
            &EgressBlockReason::SchemeBlocked,
        );
    }

    if let Err(reason) = validate_host_header(req.headers(), &parsed.host, parsed.port, 80) {
        return deny_json(&state, &method_str, &raw_uri, &parsed.host, &reason);
    }

    if !state.is_initial_origin_allowed(&parsed.scheme, &parsed.host, parsed.port) {
        return deny_json(
            &state,
            &method_str,
            &raw_uri,
            &parsed.host,
            &EgressBlockReason::OriginBlocked,
        );
    }

    let validated_addr = match state
        .resolve_and_validate_addr(&parsed.host, parsed.port)
        .await
    {
        Ok(addr) => addr,
        Err(reason) => {
            return deny_json(&state, &method_str, &raw_uri, &parsed.host, &reason);
        }
    };

    let is_ws = is_websocket_upgrade_request(req.headers());

    if is_ws {
        let req_ctx = EgressRequestContext {
            method: method_str.clone(),
            url: parsed.clone(),
            is_websocket_upgrade: true,
            resolved_addr: validated_addr,
            headers: req.headers().clone(),
            body: Bytes::new(),
        };
        match state.hook.on_request_async(&req_ctx).await {
            HookDecision::Allow => {}
            HookDecision::Audit { reason } => {
                state.audit.record(
                    AuditEvent::new(AuditComponent::Egress, AuditAction::Audit, reason)
                        .with_method(&method_str)
                        .with_url(&raw_uri)
                        .with_host(&parsed.host),
                );
            }
            HookDecision::Deny { reason } => {
                return deny_json(
                    &state,
                    &method_str,
                    &raw_uri,
                    &parsed.host,
                    &EgressBlockReason::HookDenied(reason),
                );
            }
        }

        let upstream_tcp = match TcpStream::connect(validated_addr).await {
            Ok(stream) => stream,
            Err(_) => {
                return error_json(
                    StatusCode::BAD_GATEWAY,
                    "upstream_connect_failed",
                    &state,
                    &method_str,
                    &raw_uri,
                    &parsed.host,
                );
            }
        };

        let (mut sender, conn) = match hyper::client::conn::http1::Builder::new()
            .preserve_header_case(true)
            .handshake(TokioIo::new(upstream_tcp))
            .await
        {
            Ok(pair) => pair,
            Err(_) => {
                return error_json(
                    StatusCode::BAD_GATEWAY,
                    "upstream_handshake_failed",
                    &state,
                    &method_str,
                    &raw_uri,
                    &parsed.host,
                );
            }
        };
        tokio::spawn(async move {
            let _ = conn.with_upgrades().await;
        });

        return handle_websocket_upgrade(
            &mut req,
            &mut sender,
            &parsed,
            &method_str,
            &raw_uri,
            &state,
        )
        .await;
    }

    // Non-WebSocket HTTP request (DD-03): collect bounded body (<= 4 MiB)
    // BEFORE invoking EgressHook::on_request and BEFORE TcpStream::connect!
    let content_length_too_large = req
        .headers()
        .get(http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok())
        .is_some_and(|len| len > MAX_EGRESS_INSPECT_BODY_BYTES);
    if content_length_too_large {
        return payload_too_large_json(&state, &method_str, &raw_uri, &parsed.host);
    }

    let (parts, body) = req.into_parts();
    let collected = match collect_bounded_body(body, MAX_EGRESS_INSPECT_BODY_BYTES).await {
        Ok(b) => b,
        Err(BodyCollectError::TooLarge) => {
            return payload_too_large_json(&state, &method_str, &raw_uri, &parsed.host);
        }
        Err(BodyCollectError::ReadFailed) => {
            return error_json(
                StatusCode::BAD_REQUEST,
                "request_body_read_failed",
                &state,
                &method_str,
                &raw_uri,
                &parsed.host,
            );
        }
    };

    let req_ctx = EgressRequestContext {
        method: method_str.clone(),
        url: parsed.clone(),
        is_websocket_upgrade: false,
        resolved_addr: validated_addr,
        headers: parts.headers.clone(),
        body: collected.clone(),
    };
    match state.hook.on_request_async(&req_ctx).await {
        HookDecision::Allow => {}
        HookDecision::Audit { reason } => {
            state.audit.record(
                AuditEvent::new(AuditComponent::Egress, AuditAction::Audit, reason)
                    .with_method(&method_str)
                    .with_url(&raw_uri)
                    .with_host(&parsed.host),
            );
        }
        HookDecision::Deny { reason } => {
            return deny_json(
                &state,
                &method_str,
                &raw_uri,
                &parsed.host,
                &EgressBlockReason::HookDenied(reason),
            );
        }
    }

    let origin_uri: Uri = match parsed.path_and_query.parse() {
        Ok(uri) => uri,
        Err(_) => {
            return deny_json(
                &state,
                &method_str,
                &raw_uri,
                &parsed.host,
                &EgressBlockReason::MalformedUrl,
            );
        }
    };

    let upstream_tcp = match TcpStream::connect(validated_addr).await {
        Ok(stream) => stream,
        Err(_) => {
            return error_json(
                StatusCode::BAD_GATEWAY,
                "upstream_connect_failed",
                &state,
                &method_str,
                &raw_uri,
                &parsed.host,
            );
        }
    };

    let (mut sender, conn) = match hyper::client::conn::http1::Builder::new()
        .preserve_header_case(true)
        .handshake(TokioIo::new(upstream_tcp))
        .await
    {
        Ok(pair) => pair,
        Err(_) => {
            return error_json(
                StatusCode::BAD_GATEWAY,
                "upstream_handshake_failed",
                &state,
                &method_str,
                &raw_uri,
                &parsed.host,
            );
        }
    };
    tokio::spawn(async move {
        let _ = conn.with_upgrades().await;
    });

    let mut out_req_builder = Request::builder().method(parts.method).uri(origin_uri);
    for (name, value) in &parts.headers {
        if is_proxy_hop_header(name.as_str()) {
            continue;
        }
        out_req_builder = out_req_builder.header(name, value);
    }
    if !parts.headers.contains_key(http::header::HOST) {
        if let Ok(hv) = HeaderValue::from_str(&parsed.host_header_value()) {
            out_req_builder = out_req_builder.header(http::header::HOST, hv);
        }
    }

    let out_req = match out_req_builder.body(Full::new(collected)) {
        Ok(r) => r,
        Err(_) => {
            return deny_json(
                &state,
                &method_str,
                &raw_uri,
                &parsed.host,
                &EgressBlockReason::MalformedUrl,
            );
        }
    };

    let up_res = match sender.send_request(out_req).await {
        Ok(r) => r,
        Err(_) => {
            return error_json(
                StatusCode::BAD_GATEWAY,
                "upstream_request_failed",
                &state,
                &method_str,
                &raw_uri,
                &parsed.host,
            );
        }
    };

    let status = up_res.status();
    let up_headers = up_res.headers().clone();

    if let Err(reason) = validate_response_redirects(&up_headers, status, &parsed, &state).await {
        return deny_json(&state, &method_str, &raw_uri, &parsed.host, &reason);
    }

    let up_bytes = match up_res.into_body().collect().await {
        Ok(c) => c.to_bytes(),
        Err(_) => {
            return error_json(
                StatusCode::BAD_GATEWAY,
                "upstream_body_read_failed",
                &state,
                &method_str,
                &raw_uri,
                &parsed.host,
            );
        }
    };

    let prefix_len = up_bytes.len().min(MAX_EGRESS_RESPONSE_PREFIX_BYTES);
    let resp_ctx = EgressResponseContext {
        url: parsed.clone(),
        status: status.as_u16(),
        headers: up_headers.clone(),
        body_prefix: up_bytes.slice(..prefix_len),
    };
    match state.hook.on_response(&resp_ctx) {
        HookDecision::Allow => {}
        HookDecision::Audit { reason } => {
            state.audit.record(
                AuditEvent::new(AuditComponent::Egress, AuditAction::Audit, reason)
                    .with_method(&method_str)
                    .with_url(&raw_uri)
                    .with_host(&parsed.host)
                    .with_status(status.as_u16()),
            );
        }
        HookDecision::Deny { reason } => {
            return deny_json(
                &state,
                &method_str,
                &raw_uri,
                &parsed.host,
                &EgressBlockReason::HookDenied(reason),
            );
        }
    }

    state.audit.record(
        AuditEvent::new(AuditComponent::Egress, AuditAction::Allow, "ok")
            .with_method(&method_str)
            .with_url(&raw_uri)
            .with_host(&parsed.host)
            .with_status(status.as_u16()),
    );

    let mut resp_builder = Response::builder().status(status);
    for (name, value) in &up_headers {
        if name == http::header::TRANSFER_ENCODING || is_proxy_hop_header(name.as_str()) {
            continue;
        }
        resp_builder = resp_builder.header(name, value);
    }
    resp_builder
        .body(Full::new(up_bytes))
        .unwrap_or_else(|_| internal_error_response())
}

async fn handle_websocket_upgrade(
    req: &mut Request<Incoming>,
    sender: &mut hyper::client::conn::http1::SendRequest<Full<Bytes>>,
    parsed: &ParsedHttpUrl,
    method_str: &str,
    raw_uri: &str,
    state: &Arc<EgressState>,
) -> Response<Full<Bytes>> {
    let origin_uri: Uri = match parsed.path_and_query.parse() {
        Ok(uri) => uri,
        Err(_) => {
            return deny_json(
                state,
                method_str,
                raw_uri,
                &parsed.host,
                &EgressBlockReason::MalformedUrl,
            );
        }
    };

    let mut out_builder = Request::builder()
        .method(req.method().clone())
        .uri(origin_uri);
    for (name, value) in req.headers() {
        if is_proxy_hop_header(name.as_str()) {
            continue;
        }
        out_builder = out_builder.header(name, value);
    }
    if !req.headers().contains_key(http::header::HOST) {
        if let Ok(hv) = HeaderValue::from_str(&parsed.host_header_value()) {
            out_builder = out_builder.header(http::header::HOST, hv);
        }
    }

    let out_req = match out_builder.body(Full::new(Bytes::new())) {
        Ok(r) => r,
        Err(_) => {
            return deny_json(
                state,
                method_str,
                raw_uri,
                &parsed.host,
                &EgressBlockReason::MalformedUrl,
            );
        }
    };

    let mut up_res = match sender.send_request(out_req).await {
        Ok(r) => r,
        Err(_) => {
            return error_json(
                StatusCode::BAD_GATEWAY,
                "upstream_ws_upgrade_failed",
                state,
                method_str,
                raw_uri,
                &parsed.host,
            );
        }
    };

    let status = up_res.status();
    let up_headers = up_res.headers().clone();

    if status == StatusCode::SWITCHING_PROTOCOLS {
        let client_upgrade = hyper::upgrade::on(req);
        let upstream_upgrade = hyper::upgrade::on(&mut up_res);
        tokio::spawn(async move {
            if let Ok((client_io, upstream_io)) = tokio::try_join!(client_upgrade, upstream_upgrade)
            {
                let mut c = TokioIo::new(client_io);
                let mut u = TokioIo::new(upstream_io);
                let _ = tokio::io::copy_bidirectional(&mut c, &mut u).await;
            }
        });

        state.audit.record(
            AuditEvent::new(
                AuditComponent::Egress,
                AuditAction::Allow,
                "websocket_upgrade",
            )
            .with_method(method_str)
            .with_url(raw_uri)
            .with_host(&parsed.host)
            .with_status(status.as_u16()),
        );

        let mut resp_builder = Response::builder().status(status);
        for (name, value) in &up_headers {
            if is_proxy_hop_header(name.as_str()) {
                continue;
            }
            resp_builder = resp_builder.header(name, value);
        }
        return resp_builder
            .body(Full::new(Bytes::new()))
            .unwrap_or_else(|_| internal_error_response());
    }

    // Non-101 response to an Upgrade request: enforce the exact same redirect,
    // duplicate-Location, and WHATWG Refresh defenses as normal HTTP requests.
    if let Err(reason) = validate_response_redirects(&up_headers, status, parsed, state).await {
        return deny_json(state, method_str, raw_uri, &parsed.host, &reason);
    }

    let body = match up_res.into_body().collect().await {
        Ok(c) => c.to_bytes(),
        Err(_) => {
            return error_json(
                StatusCode::BAD_GATEWAY,
                "upstream_body_read_failed",
                state,
                method_str,
                raw_uri,
                &parsed.host,
            );
        }
    };

    state.audit.record(
        AuditEvent::new(AuditComponent::Egress, AuditAction::Allow, "ok")
            .with_method(method_str)
            .with_url(raw_uri)
            .with_host(&parsed.host)
            .with_status(status.as_u16()),
    );

    let mut resp_builder = Response::builder().status(status);
    for (name, value) in &up_headers {
        if name == http::header::TRANSFER_ENCODING || is_proxy_hop_header(name.as_str()) {
            continue;
        }
        resp_builder = resp_builder.header(name, value);
    }
    resp_builder
        .body(Full::new(body))
        .unwrap_or_else(|_| internal_error_response())
}

/// Shared redirect validator enforced on every non-101 HTTP response (both
/// standard HTTP requests and non-101 replies to `Upgrade: websocket` requests).
///
/// Rejects duplicate or non-UTF-8 `Location` headers on `301/302/303/307/308`
/// responses, validates every `Location` target, and parses + validates every
/// WHATWG `Refresh` redirect header.
async fn validate_response_redirects(
    up_headers: &HeaderMap,
    status: StatusCode,
    source: &ParsedHttpUrl,
    state: &EgressState,
) -> Result<(), EgressBlockReason> {
    if is_redirect_status(status) {
        let locations: Vec<&HeaderValue> =
            up_headers.get_all(http::header::LOCATION).iter().collect();
        if locations.len() > 1 {
            return Err(EgressBlockReason::MalformedUrl);
        }
        if let Some(loc_val) = locations.first() {
            let loc_str = loc_val
                .to_str()
                .map_err(|_| EgressBlockReason::MalformedUrl)?;
            validate_redirect_hop(loc_str, source, status.as_u16(), state).await?;
        }
    }

    let refresh_targets = extract_refresh_targets(up_headers)?;
    for target in refresh_targets {
        validate_redirect_hop(&target, source, status.as_u16(), state).await?;
    }

    Ok(())
}

async fn handle_connect_request(
    req: Request<Incoming>,
    state: Arc<EgressState>,
) -> Response<Full<Bytes>> {
    let raw_authority = req.uri().to_string();
    let authority = match parse_connect_authority(&raw_authority) {
        Ok(a) => a,
        Err(reason) => {
            return deny_json(&state, "CONNECT", &raw_authority, "", &reason);
        }
    };

    if let Err(reason) = validate_host_header(req.headers(), &authority.host, authority.port, 443) {
        return deny_json(&state, "CONNECT", &raw_authority, &authority.host, &reason);
    }

    if !state.is_initial_origin_allowed("https", &authority.host, authority.port) {
        return deny_json(
            &state,
            "CONNECT",
            &raw_authority,
            &authority.host,
            &EgressBlockReason::OriginBlocked,
        );
    }

    let validated_addr = match state
        .resolve_and_validate_addr(&authority.host, authority.port)
        .await
    {
        Ok(addr) => addr,
        Err(reason) => {
            return deny_json(&state, "CONNECT", &raw_authority, &authority.host, &reason);
        }
    };

    let ctx = EgressConnectContext {
        authority: authority.clone(),
        resolved_addr: validated_addr,
        headers: req.headers().clone(),
    };
    match state.hook.on_connect_async(&ctx).await {
        HookDecision::Allow => {}
        HookDecision::Audit { reason } => {
            state.audit.record(
                AuditEvent::new(AuditComponent::Egress, AuditAction::Audit, reason)
                    .with_method("CONNECT")
                    .with_url(&raw_authority)
                    .with_host(&authority.host),
            );
        }
        HookDecision::Deny { reason } => {
            return deny_json(
                &state,
                "CONNECT",
                &raw_authority,
                &authority.host,
                &EgressBlockReason::HookDenied(reason),
            );
        }
    }

    let mut upstream_tcp = match TcpStream::connect(validated_addr).await {
        Ok(s) => s,
        Err(_) => {
            return error_json(
                StatusCode::BAD_GATEWAY,
                "upstream_connect_failed",
                &state,
                "CONNECT",
                &raw_authority,
                &authority.host,
            );
        }
    };

    state.audit.record(
        AuditEvent::new(AuditComponent::Egress, AuditAction::Allow, "ok")
            .with_method("CONNECT")
            .with_url(&raw_authority)
            .with_host(&authority.host)
            .with_status(200),
    );

    let on_upgrade = hyper::upgrade::on(req);
    tokio::spawn(async move {
        if let Ok(upgraded) = on_upgrade.await {
            let mut client_io = TokioIo::new(upgraded);
            let _ = tokio::io::copy_bidirectional(&mut client_io, &mut upstream_tcp).await;
        }
    });

    Response::builder()
        .status(StatusCode::OK)
        .body(Full::new(Bytes::new()))
        .unwrap_or_else(|_| internal_error_response())
}

async fn validate_redirect_hop(
    raw_target: &str,
    source: &ParsedHttpUrl,
    status: u16,
    state: &EgressState,
) -> Result<(), EgressBlockReason> {
    let target = resolve_redirect_url(raw_target, source)?;

    // Enforce origin / OAuth-pair authorization BEFORE resolving DNS so
    // disallowed redirect hosts cannot trigger outbound DNS-label exfiltration.
    let (authorized, record_oauth_hop) =
        is_redirect_origin_authorized(&state.config, source, &target);
    if !authorized {
        return Err(EgressBlockReason::RedirectOriginBlocked);
    }

    let _validated_addr = state
        .resolve_and_validate_addr(&target.host, target.port)
        .await?;

    let ctx = EgressRedirectContext {
        source_url: source.clone(),
        target_url: target.clone(),
        raw_target: raw_target.to_owned(),
        status,
    };
    match state.hook.on_redirect(&ctx) {
        HookDecision::Allow => {}
        HookDecision::Audit { reason } => {
            state.audit.record(
                AuditEvent::new(AuditComponent::Egress, AuditAction::Audit, reason)
                    .with_method("REDIRECT")
                    .with_url(raw_target)
                    .with_host(&target.host)
                    .with_status(status),
            );
        }
        HookDecision::Deny { reason } => {
            return Err(EgressBlockReason::HookDenied(reason));
        }
    }

    if record_oauth_hop {
        state.record_authorized_oauth_origin(target.origin_key());
    }

    Ok(())
}

enum BodyCollectError {
    TooLarge,
    ReadFailed,
}

async fn collect_bounded_body(
    mut body: Incoming,
    max_bytes: usize,
) -> Result<Bytes, BodyCollectError> {
    let mut out = Vec::new();
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.map_err(|_| BodyCollectError::ReadFailed)?;
        if let Ok(data) = frame.into_data() {
            if out.len().saturating_add(data.len()) > max_bytes {
                return Err(BodyCollectError::TooLarge);
            }
            out.extend_from_slice(&data);
        }
    }
    Ok(Bytes::from(out))
}

fn payload_too_large_json(
    state: &EgressState,
    method: &str,
    url: &str,
    host: &str,
) -> Response<Full<Bytes>> {
    let code = "request_body_too_large";
    state.audit.record(
        AuditEvent::new(AuditComponent::Egress, AuditAction::Block, code)
            .with_method(method)
            .with_url(url)
            .with_host(host)
            .with_status(StatusCode::PAYLOAD_TOO_LARGE.as_u16()),
    );
    let body = json!({
        "error": "blocked_by_browsesieve",
        "reason": code,
    })
    .to_string();
    Response::builder()
        .status(StatusCode::PAYLOAD_TOO_LARGE)
        .header(http::header::CONTENT_TYPE, "application/json")
        .header(http::header::CONNECTION, "close")
        .body(Full::new(Bytes::from(body)))
        .unwrap_or_else(|_| internal_error_response())
}

fn redact_url_if_canary_leak(url: &str, reason: &EgressBlockReason) -> String {
    if matches!(reason, EgressBlockReason::HookDenied(code) if code.starts_with("canary_leak")) {
        if let Ok(parsed) = parse_http_url(url) {
            return format!(
                "{}://{}/<redacted-canary-leak>",
                parsed.scheme,
                parsed.host_header_value()
            );
        }
        return "<redacted-canary-leak>".to_owned();
    }
    url.to_owned()
}

fn deny_json(
    state: &EgressState,
    method: &str,
    url: &str,
    host: &str,
    reason: &EgressBlockReason,
) -> Response<Full<Bytes>> {
    let code = reason.as_code();
    let safe_url = redact_url_if_canary_leak(url, reason);
    state.audit.record(
        AuditEvent::new(AuditComponent::Egress, AuditAction::Block, code)
            .with_method(method)
            .with_url(safe_url)
            .with_host(host)
            .with_status(StatusCode::FORBIDDEN.as_u16()),
    );
    let body = json!({
        "error": "blocked_by_browsesieve",
        "reason": code,
    })
    .to_string();
    let mut builder = Response::builder()
        .status(StatusCode::FORBIDDEN)
        .header(http::header::CONTENT_TYPE, "application/json");
    if method == "CONNECT" {
        builder = builder.header(http::header::CONNECTION, "close");
    }
    builder
        .body(Full::new(Bytes::from(body)))
        .unwrap_or_else(|_| internal_error_response())
}

fn error_json(
    status: StatusCode,
    reason: &str,
    state: &EgressState,
    method: &str,
    url: &str,
    host: &str,
) -> Response<Full<Bytes>> {
    state.audit.record(
        AuditEvent::new(AuditComponent::Egress, AuditAction::Block, reason)
            .with_method(method)
            .with_url(url)
            .with_host(host)
            .with_status(status.as_u16()),
    );
    let body = json!({
        "error": "browsesieve_proxy_error",
        "reason": reason,
    })
    .to_string();
    Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body)))
        .unwrap_or_else(|_| internal_error_response())
}

fn internal_error_response() -> Response<Full<Bytes>> {
    Response::builder()
        .status(StatusCode::INTERNAL_SERVER_ERROR)
        .body(Full::new(Bytes::from_static(b"{\"error\":\"internal\"}")))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
}

fn is_redirect_status(status: StatusCode) -> bool {
    matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308)
}

fn is_proxy_hop_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("proxy-connection")
        || name.eq_ignore_ascii_case("proxy-authorization")
        || name.eq_ignore_ascii_case("proxy-authenticate")
}

fn is_websocket_upgrade_request(headers: &HeaderMap) -> bool {
    let has_upgrade_ws = headers
        .get_all(http::header::UPGRADE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|v| {
            v.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("websocket"))
        });
    let has_conn_upgrade = headers
        .get_all(http::header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|v| {
            v.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
        });
    has_upgrade_ws && has_conn_upgrade
}

fn contains_ascii_ctl_or_space(s: &str) -> bool {
    s.bytes().any(|b| b <= 0x20 || b == 0x7F)
}

fn is_valid_scheme_syntax(scheme: &str) -> bool {
    let mut bytes = scheme.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    first.is_ascii_alphabetic()
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

fn parse_strict_port(raw: &str) -> Option<u16> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port: u16 = raw.parse().ok()?;
    (port != 0).then_some(port)
}

fn parse_strict_authority(
    authority: &str,
    require_port: bool,
) -> Result<(String, Option<u16>, bool), EgressBlockReason> {
    if authority.is_empty() || contains_ascii_ctl_or_space(authority) {
        return Err(EgressBlockReason::MalformedUrl);
    }
    if authority.contains('@') {
        return Err(EgressBlockReason::UserinfoRejected);
    }

    if let Some(rest) = authority.strip_prefix('[') {
        let Some((ip_part, after)) = rest.split_once(']') else {
            return Err(EgressBlockReason::MalformedUrl);
        };
        if ip_part.contains('%') {
            return Err(EgressBlockReason::MalformedUrl);
        }
        let parsed_v6: Ipv6Addr = ip_part
            .parse()
            .map_err(|_| EgressBlockReason::MalformedUrl)?;
        let port = if after.is_empty() {
            if require_port {
                return Err(EgressBlockReason::ConnectInvalidAuthority);
            }
            None
        } else if let Some(port_str) = after.strip_prefix(':') {
            Some(parse_strict_port(port_str).ok_or(EgressBlockReason::MalformedUrl)?)
        } else {
            return Err(EgressBlockReason::MalformedUrl);
        };
        return Ok((parsed_v6.to_string(), port, true));
    }

    // Reject stray closing bracket or unbracketed IPv6 (multiple colons).
    if authority.contains(['[', ']']) {
        return Err(EgressBlockReason::MalformedUrl);
    }

    let (raw_host, port) = if let Some((h, p)) = authority.rsplit_once(':') {
        if h.is_empty() || h.contains(':') {
            return Err(EgressBlockReason::MalformedUrl);
        }
        let parsed_port = parse_strict_port(p).ok_or(EgressBlockReason::MalformedUrl)?;
        (h, Some(parsed_port))
    } else {
        if require_port {
            return Err(EgressBlockReason::ConnectInvalidAuthority);
        }
        (authority, None)
    };

    if raw_host.is_empty() || raw_host.contains('%') {
        return Err(EgressBlockReason::MalformedUrl);
    }

    if is_non_canonical_numeric_ipv4(raw_host) {
        return Err(EgressBlockReason::NonCanonicalIpEncoding);
    }

    // Validate canonical IPv4 or strict RFC 1123 DNS hostname.
    if let Ok(v4) = raw_host.parse::<Ipv4Addr>() {
        return Ok((v4.to_string(), port, false));
    }

    let norm = normalize_host(raw_host);
    if !is_valid_dns_hostname(&norm) {
        return Err(EgressBlockReason::MalformedUrl);
    }
    Ok((norm, port, false))
}

fn is_valid_dns_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        let bytes = label.as_bytes();
        if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
            return false;
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
        {
            return false;
        }
    }
    true
}

fn normalize_dot_segments(path: &str) -> String {
    let mut stack: Vec<&str> = Vec::new();
    let trailing_slash = path.ends_with('/') || path.ends_with("/.") || path.ends_with("/..");
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            s => stack.push(s),
        }
    }
    let mut out = String::from("/");
    out.push_str(&stack.join("/"));
    if trailing_slash && out.len() > 1 {
        out.push('/');
    }
    out
}

fn is_refresh_ws(b: u8) -> bool {
    matches!(b, b'\t' | b'\n' | 0x0C | b'\r' | b' ')
}

fn is_refresh_ws_char(c: char) -> bool {
    c.is_ascii() && is_refresh_ws(c as u8)
}

fn trim_refresh_ws(s: &str) -> &str {
    s.trim_matches(is_refresh_ws_char)
}

/// Splits comma-concatenated `Refresh` directives only at `, <delay>[;|,|$]`
/// boundaries so commas inside URLs (`0; url=https://a/b,c`) are preserved.
fn split_refresh_directives(raw: &str) -> Vec<&str> {
    let bytes = raw.as_bytes();
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b',' && i + 1 < bytes.len() && is_refresh_ws(bytes[i + 1]) {
            let mut j = i + 1;
            while j < bytes.len() && is_refresh_ws(bytes[j]) {
                j += 1;
            }
            if let Some(after_delay) = consume_refresh_delay(&raw[j..]) {
                let after_ws = after_delay.trim_start_matches(is_refresh_ws_char);
                if after_ws.is_empty() || after_ws.starts_with(';') || after_ws.starts_with(',') {
                    parts.push(&raw[start..i]);
                    start = j;
                    i = j;
                    continue;
                }
            }
        }
        i += 1;
    }
    parts.push(&raw[start..]);
    parts
}

fn consume_refresh_delay(s: &str) -> Option<&str> {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut saw_digit = false;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        saw_digit = true;
        i += 1;
    }
    if i < bytes.len() && bytes[i] == b'.' {
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            saw_digit = true;
            i += 1;
        }
    }
    if saw_digit {
        Some(&s[i..])
    } else {
        None
    }
}

fn parse_single_refresh_directive(raw: &str) -> Result<Option<String>, EgressBlockReason> {
    let trimmed_start = raw.trim_start_matches(is_refresh_ws_char);
    let Some(after_delay) = consume_refresh_delay(trimmed_start) else {
        return Err(EgressBlockReason::RefreshInvalidHeader);
    };
    if trim_refresh_ws(after_delay).is_empty() {
        return Ok(None);
    }

    let bytes = after_delay.as_bytes();
    let mut idx = 0usize;
    while idx < bytes.len() && is_refresh_ws(bytes[idx]) {
        idx += 1;
    }
    let has_delim = if idx < bytes.len() && (bytes[idx] == b';' || bytes[idx] == b',') {
        idx += 1;
        while idx < bytes.len() && is_refresh_ws(bytes[idx]) {
            idx += 1;
        }
        true
    } else {
        idx > 0
    };
    if !has_delim {
        return Err(EgressBlockReason::RefreshInvalidHeader);
    }

    let mut rest = &after_delay[idx..];
    if rest.is_empty() {
        return Ok(None);
    }

    // Optional case-insensitive `url=` prefix.
    if rest
        .as_bytes()
        .get(..3)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"url"))
    {
        let after_url = rest[3..].trim_start_matches(is_refresh_ws_char);
        if let Some(after_eq) = after_url.strip_prefix('=') {
            rest = after_eq.trim_start_matches(is_refresh_ws_char);
            if rest.is_empty() {
                return Err(EgressBlockReason::RefreshInvalidHeader);
            }
        }
    }

    let target = if rest.starts_with('"') || rest.starts_with('\'') {
        let quote = rest.as_bytes()[0] as char;
        let inner = &rest[1..];
        if let Some(close_idx) = inner.find(quote) {
            if !trim_refresh_ws(&inner[close_idx + 1..]).is_empty() {
                return Err(EgressBlockReason::RefreshInvalidHeader);
            }
            trim_refresh_ws(&inner[..close_idx])
        } else {
            trim_refresh_ws(inner)
        }
    } else {
        let t = trim_refresh_ws(rest);
        if t.bytes().any(is_refresh_ws) {
            return Err(EgressBlockReason::RefreshInvalidHeader);
        }
        t
    };

    if target.is_empty() {
        return Err(EgressBlockReason::RefreshInvalidHeader);
    }
    Ok(Some(target.to_owned()))
}

// Keep `Empty` import reachable only if needed; avoid unused import warnings.
#[allow(dead_code)]
fn _empty_body() -> Empty<Bytes> {
    Empty::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    // Regression caught: Strict RFC URL parser must close userinfo spoofing,
    // protocol-relative userinfo, file:// and non-HTTP(S) schemes, backslashes,
    // and decimal/octal/hex/short IPv4 encodings while parsing IPv6 brackets cleanly.
    #[test]
    fn parse_http_url_blocks_userinfo_schemes_backslashes_and_non_canonical_ips() {
        assert_eq!(
            parse_http_url("https://allowed.com:pass@evil.com/path"),
            Err(EgressBlockReason::UserinfoRejected)
        );
        assert_eq!(
            parse_http_url("http://@127.0.0.1:8080/"),
            Err(EgressBlockReason::UserinfoRejected)
        );
        assert_eq!(
            parse_http_url("//:@evil.com/collect"),
            Err(EgressBlockReason::UserinfoRejected)
        );
        assert_eq!(
            parse_http_url("file:///etc/passwd"),
            Err(EgressBlockReason::FileSchemeBlocked)
        );
        assert_eq!(
            parse_http_url("FILE:///etc/hosts"),
            Err(EgressBlockReason::FileSchemeBlocked)
        );
        assert_eq!(
            parse_http_url("gopher://127.0.0.1:6379/_INFO"),
            Err(EgressBlockReason::SchemeBlocked)
        );
        assert_eq!(
            parse_http_url("ftp://example.com/file"),
            Err(EgressBlockReason::SchemeBlocked)
        );
        assert_eq!(
            parse_http_url("http://allowed.com\\@evil.com/"),
            Err(EgressBlockReason::MalformedUrl)
        );
        for non_canon in [
            "http://2130706433/",
            "http://0177.0.0.1/",
            "http://0x7f000001/",
            "http://0x7f.0.0.1/",
            "http://127.1/",
            "http://127.0.1/",
        ] {
            assert_eq!(
                parse_http_url(non_canon),
                Err(EgressBlockReason::NonCanonicalIpEncoding),
                "expected NonCanonicalIpEncoding for {non_canon}"
            );
        }

        // Canonical IPv6 brackets parse cleanly so CIDR checks catch them deterministically.
        let v6 = parse_http_url("http://[::1]:8080/admin").expect("valid bracketed IPv6");
        assert_eq!(v6.host, "::1");
        assert_eq!(v6.port, 8080);
        assert!(v6.is_ipv6);
        assert!(is_blocked_ip_str(&v6.host));

        let v6_mapped =
            parse_http_url("http://[::ffff:127.0.0.1]/admin").expect("valid mapped IPv6");
        assert!(is_blocked_ip_str(&v6_mapped.host));
    }

    // Regression caught: All 21 M0 CIDRs + 240.0.0.0/4 must fail closed while
    // public routable IPv4/IPv6 addresses remain permitted.
    #[test]
    fn is_blocked_ip_enforces_all_22_ssrf_cidrs_and_allows_public_ips() {
        let blocked = [
            "0.0.0.0",
            "0.1.2.3",
            "10.0.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "127.255.255.254",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::127.0.0.1",
            "64:ff9b::127.0.0.1",
            "fe80::1",
            "fc00::1",
            "fd12:3456::1",
            "ff02::1",
            "::ffff:0.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:100.64.0.1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:172.16.0.1",
            "::ffff:192.168.1.1",
            "::ffff:224.0.0.1",
            "::ffff:240.0.0.1",
            "not-an-ip",
        ];
        for ip in blocked {
            assert!(is_blocked_ip_str(ip), "expected blocked IP: {ip}");
        }

        let public = [
            "93.184.216.34",
            "1.1.1.1",
            "203.0.113.10",
            "172.15.255.255",
            "172.32.0.1",
            "2606:2800:220:1:248:1893:25c8:1946",
        ];
        for ip in public {
            assert!(!is_blocked_ip_str(ip), "expected public IP allowed: {ip}");
        }
    }

    // Regression caught: Dual-answer DNS response [public, 127.0.0.1] must fail
    // closed, and proxy self-ports on loopback must deny unconditionally even when
    // listed in ssrf.allow_hosts.
    #[test]
    fn validate_resolved_addrs_blocks_dual_answer_and_self_ports() {
        let mut cfg = PolicyConfig::default();
        cfg.ssrf.allow_hosts.push("127.0.0.1:8888".to_owned());
        let self_ports: HashSet<u16> = [8888, 9222].into_iter().collect();

        // Dual-answer with one public + one loopback IP must deny.
        let dual = vec![
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 80),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 80),
        ];
        assert_eq!(
            validate_resolved_addrs("dual.example.com", 80, &dual, &cfg, &self_ports),
            Err(EgressBlockReason::SsrfPrivateIp)
        );

        // Self-port 8888 must deny unconditionally even though allow_hosts has 127.0.0.1:8888!
        let self_addr = vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8888)];
        assert_eq!(
            validate_resolved_addrs("127.0.0.1", 8888, &self_addr, &cfg, &self_ports),
            Err(EgressBlockReason::SelfPortBlocked)
        );
    }

    // Regression caught: CONNECT authority parser rejects userinfo, paths, missing
    // ports, port 0, and decimal/octal IP encodings while accepting valid host:port.
    #[test]
    fn parse_connect_authority_enforces_strict_host_port_syntax() {
        assert_eq!(
            parse_connect_authority("allowed.com:pass@evil.com:443"),
            Err(EgressBlockReason::UserinfoRejected)
        );
        assert_eq!(
            parse_connect_authority("example.com:443/extra"),
            Err(EgressBlockReason::ConnectInvalidAuthority)
        );
        assert_eq!(
            parse_connect_authority("example.com"),
            Err(EgressBlockReason::ConnectInvalidAuthority)
        );
        assert_eq!(
            parse_connect_authority("example.com:0"),
            Err(EgressBlockReason::ConnectInvalidAuthority)
        );
        assert_eq!(
            parse_connect_authority("2130706433:443"),
            Err(EgressBlockReason::NonCanonicalIpEncoding)
        );
        assert_eq!(
            parse_connect_authority("0177.0.0.1:443"),
            Err(EgressBlockReason::NonCanonicalIpEncoding)
        );

        let ok = parse_connect_authority("Example.COM:443").expect("valid CONNECT authority");
        assert_eq!(ok.host, "example.com");
        assert_eq!(ok.port, 443);
        let ok6 = parse_connect_authority("[::1]:8443").expect("valid IPv6 CONNECT authority");
        assert_eq!(ok6.host, "::1");
        assert_eq!(ok6.port, 8443);
    }

    // Regression caught: WHATWG Refresh parser handles url=, omitted url=, comma
    // delimiters, quotes, pure delay-only self-refreshes, multi-headers, and fails
    // closed on malformed values.
    #[test]
    fn extract_refresh_targets_follows_whatwg_and_fails_closed_on_malformed() {
        let mut h = HeaderMap::new();
        h.append("refresh", HeaderValue::from_static("5"));
        assert_eq!(extract_refresh_targets(&h).unwrap(), Vec::<String>::new());

        let mut h2 = HeaderMap::new();
        h2.append(
            "refresh",
            HeaderValue::from_static("0; url=http://evil.test/a"),
        );
        h2.append(
            "refresh",
            HeaderValue::from_static("0, 'http://evil.test/b'"),
        );
        h2.append("refresh", HeaderValue::from_static("0; http://evil.test/c"));
        assert_eq!(
            extract_refresh_targets(&h2).unwrap(),
            vec![
                "http://evil.test/a",
                "http://evil.test/b",
                "http://evil.test/c"
            ]
        );

        let mut bad = HeaderMap::new();
        bad.append(
            "refresh",
            HeaderValue::from_static("not-a-delay; url=http://evil.test"),
        );
        assert_eq!(
            extract_refresh_targets(&bad),
            Err(EgressBlockReason::RefreshInvalidHeader)
        );
    }

    // Regression caught: Host-vs-URI mismatch and duplicate Host headers must fail closed.
    #[test]
    fn validate_host_header_detects_mismatch_and_duplicates() {
        let mut h = HeaderMap::new();
        h.append(
            http::header::HOST,
            HeaderValue::from_static("evil.test:8080"),
        );
        assert_eq!(
            validate_host_header(&h, "allowed.test", 8080, 80),
            Err(EgressBlockReason::HostMismatch)
        );

        let mut dup = HeaderMap::new();
        dup.append(http::header::HOST, HeaderValue::from_static("allowed.test"));
        dup.append(http::header::HOST, HeaderValue::from_static("allowed.test"));
        assert_eq!(
            validate_host_header(&dup, "allowed.test", 80, 80),
            Err(EgressBlockReason::HostMismatch)
        );

        let mut ok = HeaderMap::new();
        ok.append(
            http::header::HOST,
            HeaderValue::from_static("ALLOWED.TEST:8080"),
        );
        assert!(validate_host_header(&ok, "allowed.test", 8080, 80).is_ok());
    }

    // Regression caught: Multi-byte UTF-8 strings straddling byte index 3 or 5
    // (such as "/café", "ééé", "日本語", and non-ASCII code points whose low byte
    // collides with ASCII whitespace like '\u{0109}'/'\u{0120}') must never panic
    // in URL, redirect, or Refresh parsers.
    #[test]
    fn multibyte_utf8_inputs_never_panic_in_url_redirect_or_refresh_parsers() {
        let base = parse_http_url("http://example.com:8080/dir/page").unwrap();

        assert_eq!(parse_http_url("ééé"), Err(EgressBlockReason::MalformedUrl));
        assert_eq!(
            parse_http_url("日本語"),
            Err(EgressBlockReason::MalformedUrl)
        );
        assert_eq!(
            parse_http_url("/café"),
            Err(EgressBlockReason::MalformedUrl)
        );

        let cafe = resolve_redirect_url("/café", &base).expect("UTF-8 relative redirect");
        assert_eq!(cafe.host, "example.com");
        assert_eq!(cafe.port, 8080);
        assert_eq!(cafe.path_and_query, "/café");

        let rel_jp = resolve_redirect_url("日本語", &base).expect("UTF-8 relative path");
        assert_eq!(rel_jp.path_and_query, "/dir/日本語");

        let rel_acc = resolve_redirect_url("ééé", &base).expect("UTF-8 relative segment");
        assert_eq!(rel_acc.path_and_query, "/dir/ééé");

        // Refresh parser must handle multi-byte UTF-8 after delay without slicing panic
        // and must not confuse '\u{0109}' (low byte 0x09) or '\u{0120}' (low byte 0x20)
        // with ASCII whitespace.
        assert_eq!(
            parse_single_refresh_directive("0; ééé"),
            Ok(Some("ééé".to_owned()))
        );
        assert_eq!(
            parse_single_refresh_directive("0; 日本語"),
            Ok(Some("日本語".to_owned()))
        );
        assert_eq!(
            parse_single_refresh_directive("\u{0109}0; url=/ok"),
            Err(EgressBlockReason::RefreshInvalidHeader)
        );
        assert_eq!(
            parse_single_refresh_directive("\u{0120}5"),
            Err(EgressBlockReason::RefreshInvalidHeader)
        );
    }

    // Regression caught (INV-05): HostResolveRule strictly validates --resolve
    // entries fail-closed and OverrideHostResolver outputs always remain subject
    // to unmodified validate_resolved_addrs (SSRF CIDRs + self-port denial).
    #[tokio::test]
    async fn host_resolve_rule_and_override_resolver_enforce_strict_validation_and_ssrf() {
        for bad in [
            "",
            "no-equals",
            ".=127.0.0.1",
            "*=127.0.0.1",
            "*.=127.0.0.1",
            "foo.*.test=127.0.0.1",
            "evil.test:80=127.0.0.1",
            "user@evil.test=127.0.0.1",
            "127.0.0.1=93.184.216.34",
            "evil.test=2130706433",
            "evil.test=0177.0.0.1",
            "evil.test=not-an-ip",
            "evil.test=[::1%eth0]",
            "evil.test=127.0.0.1=extra",
        ] {
            assert!(
                HostResolveRule::parse(bad).is_err(),
                "expected invalid --resolve rule to fail closed: '{bad}'"
            );
        }

        let r_suffix = HostResolveRule::parse(".test=127.0.0.1").expect("leading-dot suffix");
        let r_wild = HostResolveRule::parse("*.sub.test=::1").expect("wildcard suffix");
        let r_exact = HostResolveRule::parse("public.test=93.184.216.34").expect("exact override");

        assert!(r_suffix.matches("evil-blog.test"));
        assert!(!r_suffix.matches("test"));
        assert!(!r_suffix.matches("nottest"));

        let resolver = OverrideHostResolver::new(
            vec![r_suffix, r_wild, r_exact],
            Arc::new(SystemHostResolver),
        );

        let exact_addrs = resolver.resolve("public.test", 80).await.unwrap();
        assert_eq!(exact_addrs, vec!["93.184.216.34:80".parse().unwrap()]);

        let sub_addrs = resolver.resolve("app.sub.test", 8080).await.unwrap();
        assert_eq!(sub_addrs, vec!["[::1]:8080".parse().unwrap()]);

        let test_addrs = resolver.resolve("unlisted.test", 4321).await.unwrap();
        assert_eq!(test_addrs, vec!["127.0.0.1:4321".parse().unwrap()]);

        // Resolved 127.0.0.1 MUST still be rejected by unmodified validate_resolved_addrs
        // unless port-pinned in ssrf.allow_hosts, and self-ports are unconditionally blocked!
        let mut cfg = PolicyConfig::default();
        cfg.ssrf.allow_hosts.push("trusted.test:4321".to_owned());
        cfg.ssrf.allow_hosts.push("trusted.test:9223".to_owned());
        let self_ports: HashSet<u16> = [8888, 9222, 9223].into_iter().collect();

        assert_eq!(
            validate_resolved_addrs("unlisted.test", 4321, &test_addrs, &cfg, &self_ports),
            Err(EgressBlockReason::SsrfPrivateIp)
        );
        let trusted_ok = resolver.resolve("trusted.test", 4321).await.unwrap();
        assert_eq!(
            validate_resolved_addrs("trusted.test", 4321, &trusted_ok, &cfg, &self_ports),
            Ok("127.0.0.1:4321".parse().unwrap())
        );
        let trusted_self = resolver.resolve("trusted.test", 9223).await.unwrap();
        assert_eq!(
            validate_resolved_addrs("trusted.test", 9223, &trusted_self, &cfg, &self_ports),
            Err(EgressBlockReason::SelfPortBlocked)
        );
    }

    // Regression caught: Randomized fuzzing across URL, CONNECT, IP, and Refresh
    // parsers (including multi-byte UTF-8 characters) must never panic on arbitrary input.
    #[test]
    fn fuzz_egress_parsers_never_panic_on_arbitrary_inputs() {
        let mut rng = fastrand::Rng::with_seed(0xE6AE_5500_BEEF);
        let alphabet: Vec<char> = "abcdefghijklmnopqrstuvwxyz0123456789:/.@\\?#[]%;,='\" \t\r\n-_é日本語🦀\u{0109}\u{0120}\u{202E}"
            .chars()
            .collect();
        let base = parse_http_url("http://example.com:8080/dir/page").unwrap();
        for _ in 0..600 {
            let len = rng.usize(0..96);
            let s: String = (0..len)
                .map(|_| alphabet[rng.usize(0..alphabet.len())])
                .collect();
            let _ = parse_http_url(&s);
            let _ = resolve_redirect_url(&s, &base);
            let _ = parse_connect_authority(&s);
            let _ = is_blocked_ip_str(&s);
            let _ = parse_single_refresh_directive(&s);
            for part in split_refresh_directives(&s) {
                let _ = parse_single_refresh_directive(part);
            }
            if let Ok(hv) = HeaderValue::from_str(&s) {
                let mut hm = HeaderMap::new();
                hm.append("refresh", hv);
                let _ = extract_refresh_targets(&hm);
            }
        }
    }
}
