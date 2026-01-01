//! Optional async HTTP/1.1 approval & external-scoring webhook client (BS-013).
//!
//! # Module Contract
//! - Disabled by default (`PolicyConfig::default().webhook.enabled == false`)
//!   with zero ML or TLS crate dependencies (`hyper 1.13.1` plain HTTP/1.1).
//! - Fails closed on `https://` URLs with an actionable TLS-sidecar message,
//!   userinfo or malformed URLs, missing or control-char-contaminated bearer
//!   token env vars, proxy self-port recursion (both static loopback and
//!   post-DNS resolved addresses), timeouts, `30x` redirects (never followed),
//!   non-`200` responses, oversized response bodies (`> max_response_bytes`),
//!   and malformed or ambiguous JSON payloads.
//! - Transmits **only** strictly redacted metadata via [`WebhookRequest`]:
//!   no request bodies, URL paths, query strings, headers, cookies, or canaries
//!   are representable on the wire.
//! - Emits a structured [`AuditEvent`] (`AuditComponent::Webhook`) on every
//!   allow or deny outcome and never logs bearer tokens.

use std::collections::HashSet;
use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderValue, Method, Request, StatusCode, Uri};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::net::TcpStream;

use crate::audit::{AuditAction, AuditComponent, AuditEvent, AuditSink};
use crate::config::{
    is_loopback_or_unspecified_host, is_loopback_or_unspecified_ip, parse_webhook_url,
    validate_webhook_config, ConfigError, OriginTier, ParsedWebhookUrl, WebhookConfig,
};
use crate::egress_proxy::{HostResolver, SystemHostResolver};

/// Wire schema version for [`WebhookRequest`].
pub const WEBHOOK_SCHEMA_VERSION: u32 = 1;

/// Maximum length of a sanitized remote webhook denial reason string stored in audit logs.
const MAX_REMOTE_REASON_LEN: usize = 128;

/// Errors returned when constructing and validating a [`WebhookClient`].
#[derive(Debug, Error)]
pub enum WebhookError {
    /// Policy configuration validation failed (`https://`, bounds, userinfo, etc.).
    #[error(transparent)]
    InvalidConfig(#[from] ConfigError),
    /// Attempted to construct a client from a disabled [`WebhookConfig`].
    #[error("webhook is disabled in policy configuration")]
    Disabled,
    /// Configured `webhook.bearer_token_env` environment variable is missing or empty.
    #[error("webhook bearer token environment variable '{env_var}' is unset or empty")]
    MissingBearerEnvVar {
        /// Environment variable name (value is never logged).
        env_var: String,
    },
    /// Bearer token resolved from environment contains invalid HTTP header bytes.
    #[error("webhook bearer token from '{env_var}' contains invalid HTTP header characters")]
    InvalidBearerToken {
        /// Environment variable name (value is never logged).
        env_var: String,
    },
    /// Webhook URL directly targets a local proxy self-port (recursion guard).
    #[error("webhook.url targets proxy self-port {port} on loopback; refusing self-recursion")]
    SelfPortBlocked {
        /// Blocked local proxy port.
        port: u16,
    },
}

/// Strictly redacted metadata sent to the optional external webhook endpoint.
///
/// By construction, this struct omits request bodies, URL paths, query strings,
/// HTTP headers, cookies, and session canaries so sensitive browser data can
/// never be transmitted to an external scorer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookRequest {
    /// Wire schema version (`1`).
    pub schema_version: u32,
    /// Chokepoint that escalated this decision (`"egress"` or `"cdp"`).
    pub component: String,
    /// Machine-readable taint policy reason (`"tainted_cross_origin_write"`,
    /// `"tainted_same_origin_ugc_write"`, or `"tainted_sensitive_nav"`).
    pub reason: String,
    /// HTTP verb (e.g. `"POST"`) or CDP method (e.g. `"Page.navigate"`).
    pub method: String,
    /// Redacted target origin (`scheme://host:port`) with zero path/query/userinfo.
    pub target_origin: String,
    /// Normalized target hostname.
    pub target_host: String,
    /// Target TCP port (`1..=65535`).
    pub target_port: u16,
    /// Security trust tier assigned to `target_origin`.
    pub target_tier: String,
    /// Active taint bitmask (`TAINT_FLAG_*`) at the time of escalation.
    pub taint_flags: u32,
    /// Whether the target matched a configured `origins.ugc_paths` pattern.
    pub is_ugc_path: bool,
}

impl WebhookRequest {
    /// Constructs a strictly redacted [`WebhookRequest`] from origin-level metadata only.
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn from_redacted(
        component: AuditComponent,
        reason: impl Into<String>,
        method: impl Into<String>,
        scheme: &str,
        host: &str,
        port: u16,
        tier: OriginTier,
        taint_flags: u32,
        is_ugc_path: bool,
    ) -> Self {
        let comp = match component {
            AuditComponent::Egress => "egress",
            AuditComponent::Cdp => "cdp",
            AuditComponent::Webhook => "webhook",
        };
        let norm_scheme = scheme.to_ascii_lowercase();
        let norm_host = host.to_ascii_lowercase();
        let target_origin = if norm_host.contains(':') && !norm_host.starts_with('[') {
            format!("{norm_scheme}://[{norm_host}]:{port}")
        } else {
            format!("{norm_scheme}://{norm_host}:{port}")
        };
        Self {
            schema_version: WEBHOOK_SCHEMA_VERSION,
            component: comp.to_owned(),
            reason: reason.into(),
            method: method.into(),
            target_origin,
            target_host: norm_host,
            target_port: port,
            target_tier: tier.as_str().to_owned(),
            taint_flags,
            is_ugc_path,
        }
    }
}

/// Fail-closed verdict returned by [`WebhookClient::evaluate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WebhookOutcome {
    /// External webhook returned HTTP `200` with `{"decision": "allow"}`.
    Allow,
    /// External webhook denied the action or failed closed due to any transport,
    /// policy, timeout, redirect, size, or parse error.
    Deny {
        /// Sanitized machine-readable denial reason.
        reason: String,
    },
}

#[derive(Debug, Deserialize)]
struct WebhookResponseBody {
    decision: String,
    #[serde(default)]
    reason: Option<String>,
}

/// Async plain-HTTP/1.1 client for optional external approval or scoring hooks.
pub struct WebhookClient {
    parsed_url: ParsedWebhookUrl,
    timeout: Duration,
    max_response_bytes: usize,
    /// Pre-formatted `Authorization: Bearer <token>` header value (never logged).
    auth_header: Option<HeaderValue>,
    /// Protected local proxy ports (egress, CDP, loopback upstream CDP) that the
    /// webhook client refuses to dial on loopback/unspecified addresses.
    self_ports: Mutex<HashSet<u16>>,
    resolver: Arc<dyn HostResolver>,
    audit: Arc<dyn AuditSink>,
}

impl fmt::Debug for WebhookClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebhookClient")
            .field("host", &self.parsed_url.host)
            .field("port", &self.parsed_url.port)
            .field("timeout", &self.timeout)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("has_bearer_token", &self.auth_header.is_some())
            .finish_non_exhaustive()
    }
}

impl WebhookClient {
    /// Builds a validated [`WebhookClient`] backed by [`SystemHostResolver`].
    ///
    /// Reads `config.bearer_token_env` from the process environment when set
    /// and fails closed if missing, empty, or invalid.
    pub fn new(
        config: WebhookConfig,
        self_ports: HashSet<u16>,
        audit: Arc<dyn AuditSink>,
    ) -> Result<Self, WebhookError> {
        Self::with_resolver_and_env(
            config,
            self_ports,
            Arc::new(SystemHostResolver),
            audit,
            |var| std::env::var(var).ok(),
        )
    }

    /// Builds a validated [`WebhookClient`] with an injectable [`HostResolver`]
    /// (for deterministic offline and DNS-rebinding self-port tests).
    pub fn with_resolver(
        config: WebhookConfig,
        self_ports: HashSet<u16>,
        resolver: Arc<dyn HostResolver>,
        audit: Arc<dyn AuditSink>,
    ) -> Result<Self, WebhookError> {
        Self::with_resolver_and_env(config, self_ports, resolver, audit, |var| {
            std::env::var(var).ok()
        })
    }

    /// Builds a validated [`WebhookClient`] with injectable resolver and
    /// environment lookup (avoids process-global env mutation in parallel tests).
    pub fn with_resolver_and_env<F>(
        config: WebhookConfig,
        self_ports: HashSet<u16>,
        resolver: Arc<dyn HostResolver>,
        audit: Arc<dyn AuditSink>,
        env_lookup: F,
    ) -> Result<Self, WebhookError>
    where
        F: FnOnce(&str) -> Option<String>,
    {
        if !config.enabled {
            return Err(WebhookError::Disabled);
        }
        validate_webhook_config(&config)?;

        let raw_url = config.url.as_deref().ok_or(ConfigError::InvalidWebhook {
            reason: "webhook.url is required when webhook.enabled is true",
        })?;
        let parsed_url = parse_webhook_url(raw_url)?;

        if is_loopback_or_unspecified_host(&parsed_url.host)
            && self_ports.contains(&parsed_url.port)
        {
            return Err(WebhookError::SelfPortBlocked {
                port: parsed_url.port,
            });
        }

        let auth_header = match config.bearer_token_env.as_deref() {
            None => None,
            Some(env_name) => {
                let raw_token =
                    env_lookup(env_name)
                        .filter(|v| !v.is_empty())
                        .ok_or_else(|| WebhookError::MissingBearerEnvVar {
                            env_var: env_name.to_owned(),
                        })?;
                if raw_token.bytes().any(|b| b < 0x20 || b == 0x7F) {
                    return Err(WebhookError::InvalidBearerToken {
                        env_var: env_name.to_owned(),
                    });
                }
                let header_str = format!("Bearer {raw_token}");
                let hv = HeaderValue::from_str(&header_str).map_err(|_| {
                    WebhookError::InvalidBearerToken {
                        env_var: env_name.to_owned(),
                    }
                })?;
                Some(hv)
            }
        };

        Ok(Self {
            parsed_url,
            timeout: Duration::from_millis(config.timeout_ms),
            max_response_bytes: config.max_response_bytes,
            auth_header,
            self_ports: Mutex::new(self_ports),
            resolver,
            audit,
        })
    }

    /// Registers an additional local proxy port (e.g. an ephemeral `:0` bound
    /// egress or CDP listener port) in the self-recursion denylist.
    pub fn register_self_port(&self, port: u16) {
        if port == 0 {
            return;
        }
        let mut guard = match self.self_ports.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.insert(port);
    }

    fn snapshot_self_ports(&self) -> Result<HashSet<u16>, &'static str> {
        self.self_ports
            .lock()
            .map(|g| g.clone())
            .map_err(|_| "webhook_lock_poisoned")
    }

    /// Sends a redacted [`WebhookRequest`] via plain HTTP/1.1 and returns a
    /// fail-closed [`WebhookOutcome`], emitting an [`AuditEvent`] on every call.
    pub async fn evaluate(&self, req: &WebhookRequest) -> WebhookOutcome {
        match tokio::time::timeout(self.timeout, self.evaluate_inner(req)).await {
            Ok(outcome) => outcome,
            Err(_) => self.deny_with_audit(req, "webhook_timeout", None),
        }
    }

    async fn evaluate_inner(&self, req: &WebhookRequest) -> WebhookOutcome {
        let Ok(self_ports) = self.snapshot_self_ports() else {
            return self.deny_with_audit(req, "webhook_lock_poisoned", None);
        };

        // Resolve target host once and enforce self-port recursion guard on EVERY answer.
        let addrs = match self
            .resolver
            .resolve(&self.parsed_url.host, self.parsed_url.port)
            .await
        {
            Ok(a) if !a.is_empty() => a,
            _ => return self.deny_with_audit(req, "webhook_dns_failed", None),
        };

        for addr in &addrs {
            if self_ports.contains(&addr.port()) && is_loopback_or_unspecified_ip(addr.ip()) {
                return self.deny_with_audit(req, "webhook_self_port_blocked", None);
            }
        }
        let target_addr: SocketAddr = addrs[0];

        let payload = match serde_json::to_vec(req) {
            Ok(bytes) => bytes,
            Err(_) => return self.deny_with_audit(req, "webhook_serialize_failed", None),
        };

        let uri: Uri = match self.parsed_url.path_and_query.parse() {
            Ok(u) => u,
            Err(_) => return self.deny_with_audit(req, "webhook_invalid_uri", None),
        };

        let stream = match TcpStream::connect(target_addr).await {
            Ok(s) => s,
            Err(_) => return self.deny_with_audit(req, "webhook_connect_failed", None),
        };

        let (mut sender, conn) = match hyper::client::conn::http1::Builder::new()
            .handshake(TokioIo::new(stream))
            .await
        {
            Ok(pair) => pair,
            Err(_) => return self.deny_with_audit(req, "webhook_handshake_failed", None),
        };
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let mut builder = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(http::header::HOST, self.parsed_url.host_header_value())
            .header(http::header::CONTENT_TYPE, "application/json")
            .header(http::header::CONTENT_LENGTH, payload.len())
            .header(http::header::CONNECTION, "close");
        if let Some(ref auth) = self.auth_header {
            builder = builder.header(http::header::AUTHORIZATION, auth.clone());
        }

        let http_req = match builder.body(Full::new(Bytes::from(payload))) {
            Ok(r) => r,
            Err(_) => return self.deny_with_audit(req, "webhook_request_build_failed", None),
        };

        let resp = match sender.send_request(http_req).await {
            Ok(r) => r,
            Err(_) => return self.deny_with_audit(req, "webhook_send_failed", None),
        };

        let status = resp.status();
        // Never follow 30x redirects.
        if status.is_redirection() {
            return self.deny_with_audit(req, "webhook_redirect_blocked", Some(status.as_u16()));
        }
        if status != StatusCode::OK {
            return self.deny_with_audit(req, "webhook_non_200_status", Some(status.as_u16()));
        }

        let content_length_too_large = resp
            .headers()
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<usize>().ok())
            .is_some_and(|len| len > self.max_response_bytes);
        if content_length_too_large {
            return self.deny_with_audit(req, "webhook_response_too_large", Some(status.as_u16()));
        }

        let body_bytes =
            match collect_bounded_response(resp.into_body(), self.max_response_bytes).await {
                Ok(b) => b,
                Err(CollectErr::TooLarge) => {
                    return self.deny_with_audit(
                        req,
                        "webhook_response_too_large",
                        Some(status.as_u16()),
                    );
                }
                Err(CollectErr::ReadFailed) => {
                    return self.deny_with_audit(
                        req,
                        "webhook_response_read_failed",
                        Some(status.as_u16()),
                    );
                }
            };

        let parsed: WebhookResponseBody = match serde_json::from_slice(&body_bytes) {
            Ok(v) => v,
            Err(_) => {
                return self.deny_with_audit(
                    req,
                    "webhook_invalid_response",
                    Some(status.as_u16()),
                );
            }
        };

        match parsed.decision.as_str() {
            "allow" => {
                self.audit.record(
                    AuditEvent::new(AuditComponent::Webhook, AuditAction::Allow, "webhook_allow")
                        .with_method(&req.method)
                        .with_host(&req.target_host)
                        .with_status(StatusCode::OK.as_u16()),
                );
                WebhookOutcome::Allow
            }
            "deny" => {
                let reason = parsed
                    .reason
                    .as_deref()
                    .map(sanitize_remote_reason)
                    .filter(|r| !r.is_empty())
                    .unwrap_or_else(|| "webhook_denied".to_owned());
                self.deny_with_audit(req, &reason, Some(StatusCode::OK.as_u16()))
            }
            _ => self.deny_with_audit(req, "webhook_invalid_decision", Some(status.as_u16())),
        }
    }

    fn deny_with_audit(
        &self,
        req: &WebhookRequest,
        reason: &str,
        status: Option<u16>,
    ) -> WebhookOutcome {
        let mut ev = AuditEvent::new(AuditComponent::Webhook, AuditAction::Block, reason)
            .with_method(&req.method)
            .with_host(&req.target_host);
        if let Some(code) = status {
            ev = ev.with_status(code);
        }
        self.audit.record(ev);
        WebhookOutcome::Deny {
            reason: reason.to_owned(),
        }
    }
}

enum CollectErr {
    TooLarge,
    ReadFailed,
}

async fn collect_bounded_response(
    mut body: Incoming,
    max_bytes: usize,
) -> Result<Bytes, CollectErr> {
    let mut out = Vec::new();
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.map_err(|_| CollectErr::ReadFailed)?;
        if let Ok(data) = frame.into_data() {
            if out.len().saturating_add(data.len()) > max_bytes {
                return Err(CollectErr::TooLarge);
            }
            out.extend_from_slice(&data);
        }
    }
    Ok(Bytes::from(out))
}

fn sanitize_remote_reason(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_REMOTE_REASON_LEN));
    for ch in raw.chars() {
        if out.len() >= MAX_REMOTE_REASON_LEN {
            break;
        }
        if ch.is_ascii_graphic() || ch == ' ' {
            out.push(ch);
        }
    }
    out.trim().to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::MemoryAuditSink;

    fn sample_request() -> WebhookRequest {
        WebhookRequest::from_redacted(
            AuditComponent::Egress,
            "tainted_cross_origin_write",
            "POST",
            "http",
            "trusted-mail.test",
            8080,
            OriginTier::TrustedSensitive,
            1,
            false,
        )
    }

    // Regression caught: WebhookClient::new must fail closed on disabled config,
    // https:// URLs (with actionable TLS-sidecar guidance), missing/invalid bearer
    // token env vars, and static loopback self-port targets, while redacting tokens in Debug.
    #[test]
    fn webhook_client_new_fails_closed_on_https_missing_env_and_self_port() {
        let audit = Arc::new(MemoryAuditSink::new());

        assert!(matches!(
            WebhookClient::new(WebhookConfig::default(), HashSet::new(), audit.clone()),
            Err(WebhookError::Disabled)
        ));

        let https_cfg = WebhookConfig {
            enabled: true,
            url: Some("https://remote-scorer.example/eval".to_owned()),
            ..WebhookConfig::default()
        };
        let err = WebhookClient::new(https_cfg, HashSet::new(), audit.clone())
            .expect_err("https:// must fail closed");
        assert!(err.to_string().contains("sidecar"));

        let missing_env_cfg = WebhookConfig {
            enabled: true,
            url: Some("http://127.0.0.1:9443/eval".to_owned()),
            bearer_token_env: Some("BROWSESIEVE_DEFINITELY_MISSING_TOKEN_999".to_owned()),
            ..WebhookConfig::default()
        };
        assert!(matches!(
            WebhookClient::with_resolver_and_env(
                missing_env_cfg,
                HashSet::new(),
                Arc::new(SystemHostResolver),
                audit.clone(),
                |_| None
            ),
            Err(WebhookError::MissingBearerEnvVar { .. })
        ));

        let newline_token_cfg = WebhookConfig {
            enabled: true,
            url: Some("http://127.0.0.1:9443/eval".to_owned()),
            bearer_token_env: Some("INJECTED_TOKEN".to_owned()),
            ..WebhookConfig::default()
        };
        assert!(matches!(
            WebhookClient::with_resolver_and_env(
                newline_token_cfg,
                HashSet::new(),
                Arc::new(SystemHostResolver),
                audit.clone(),
                |_| Some("secret\r\nX-Evil: 1".to_owned())
            ),
            Err(WebhookError::InvalidBearerToken { .. })
        ));

        let self_port_cfg = WebhookConfig {
            enabled: true,
            url: Some("http://127.0.0.1:8888/hook".to_owned()),
            ..WebhookConfig::default()
        };
        let self_ports: HashSet<u16> = [8888, 9222].into_iter().collect();
        assert!(matches!(
            WebhookClient::new(self_port_cfg, self_ports, audit.clone()),
            Err(WebhookError::SelfPortBlocked { port: 8888 })
        ));

        // Debug representation MUST never leak the resolved bearer token.
        let valid_cfg = WebhookConfig {
            enabled: true,
            url: Some("http://127.0.0.1:9443/eval".to_owned()),
            bearer_token_env: Some("MY_SECRET_TOKEN".to_owned()),
            ..WebhookConfig::default()
        };
        let client = WebhookClient::with_resolver_and_env(
            valid_cfg,
            HashSet::new(),
            Arc::new(SystemHostResolver),
            audit,
            |_| Some("SUPER_SECRET_BEARER_VALUE_42".to_owned()),
        )
        .expect("valid webhook client");
        let debug_str = format!("{client:?}");
        assert!(!debug_str.contains("SUPER_SECRET_BEARER_VALUE_42"));
        assert!(debug_str.contains("has_bearer_token: true"));
    }

    // Regression caught: WebhookRequest serialization must contain strictly redacted
    // origin metadata and zero fields for bodies, queries, headers, cookies, or canaries.
    #[test]
    fn webhook_request_serializes_only_redacted_metadata() {
        let req = sample_request();
        let val: serde_json::Value = serde_json::to_value(&req).unwrap();
        let obj = val.as_object().unwrap();
        assert_eq!(obj["schema_version"], 1);
        assert_eq!(obj["component"], "egress");
        assert_eq!(obj["reason"], "tainted_cross_origin_write");
        assert_eq!(obj["method"], "POST");
        assert_eq!(obj["target_origin"], "http://trusted-mail.test:8080");
        assert_eq!(obj["target_host"], "trusted-mail.test");
        assert_eq!(obj["target_port"], 8080);
        assert_eq!(obj["target_tier"], "trusted_sensitive");
        assert_eq!(obj["taint_flags"], 1);
        assert_eq!(obj["is_ugc_path"], false);
        assert_eq!(
            obj.len(),
            10,
            "WebhookRequest must contain no unredacted body/query/header/cookie/canary fields"
        );
    }

    // Regression caught: Post-DNS self-port recursion (e.g. a DNS-rebinding webhook
    // hostname resolving to 127.0.0.1:<egress_port>) must fail closed with
    // webhook_self_port_blocked before any TCP connection is attempted.
    #[tokio::test]
    async fn webhook_client_blocks_post_dns_self_port_recursion() {
        struct RebindToLoopback;
        impl HostResolver for RebindToLoopback {
            fn resolve<'a>(
                &'a self,
                _host: &'a str,
                port: u16,
            ) -> std::pin::Pin<
                Box<
                    dyn std::future::Future<
                            Output = Result<Vec<SocketAddr>, crate::egress_proxy::EgressError>,
                        > + Send
                        + 'a,
                >,
            > {
                Box::pin(async move { Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))]) })
            }
        }

        let audit = Arc::new(MemoryAuditSink::new());
        let cfg = WebhookConfig {
            enabled: true,
            url: Some("http://rebind-hook.example:8888/eval".to_owned()),
            ..WebhookConfig::default()
        };
        let self_ports: HashSet<u16> = [8888].into_iter().collect();
        let client = WebhookClient::with_resolver(
            cfg,
            self_ports,
            Arc::new(RebindToLoopback),
            audit.clone(),
        )
        .expect("non-loopback hostname passes static check");

        let outcome = client.evaluate(&sample_request()).await;
        assert_eq!(
            outcome,
            WebhookOutcome::Deny {
                reason: "webhook_self_port_blocked".to_owned()
            }
        );
        assert!(audit.snapshot().iter().any(|e| {
            e.component == AuditComponent::Webhook
                && e.action == AuditAction::Block
                && e.reason == "webhook_self_port_blocked"
        }));
    }
}
