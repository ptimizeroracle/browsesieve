//! Structured audit event model and narrow sink abstraction shared by both
//! chokepoints (`egress_proxy` and `cdp_proxy`).
//!
//! # Contract
//! - `AuditSink::record` is non-blocking, infallible, and panic-free so audit
//!   logging never stalls or crashes proxy traffic.
//! - `TracingAuditSink` emits structured `tracing` events formatted as JSONL
//!   by `tracing-subscriber` in the CLI binary.
//! - `MemoryAuditSink` captures events in-process for deterministic test
//!   assertions and future Milestone 2/3 telemetry consumers.

use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

/// Which chokepoint emitted an [`AuditEvent`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditComponent {
    /// Local HTTP/1.1 + WebSocket + CONNECT egress proxy (`--proxy-server`).
    Egress,
    /// Local HTTP `/json/*` + WebSocket CDP proxy (`--cdp-endpoint`).
    Cdp,
    /// Optional external approval / scoring webhook (`src/webhook.rs`).
    Webhook,
}

/// Security disposition recorded for a single evaluated event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditAction {
    /// Traffic or CDP command satisfied all active policy invariants.
    Allow,
    /// Traffic or CDP command was permitted under `audit` mode and logged.
    Audit,
    /// Traffic or CDP command was denied fail-closed.
    Block,
}

/// Structured JSONL audit record emitted for every policy decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    /// Unix epoch timestamp in milliseconds.
    pub timestamp_ms: u64,
    /// Chokepoint that made the decision.
    pub component: AuditComponent,
    /// Disposition taken (`allow`, `audit`, or `block`).
    pub action: AuditAction,
    /// Machine-readable reason code (e.g. `ssrf_private_ip`, `cdp_method_blocked`).
    pub reason: String,
    /// HTTP method (`GET`, `CONNECT`, etc.) or CDP method (`Network.getAllCookies`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    /// Target URL or CONNECT authority when applicable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Normalized target hostname when applicable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// CDP flattened `sessionId` when applicable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// HTTP status code returned to the client when applicable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
}

impl AuditEvent {
    /// Constructs a timestamped audit event for the given chokepoint, action,
    /// and machine-readable reason code.
    #[must_use]
    pub fn new(component: AuditComponent, action: AuditAction, reason: impl Into<String>) -> Self {
        let timestamp_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0);
        Self {
            timestamp_ms,
            component,
            action,
            reason: reason.into(),
            method: None,
            url: None,
            host: None,
            session_id: None,
            status: None,
        }
    }

    /// Attaches an HTTP or CDP method name.
    #[must_use]
    pub fn with_method(mut self, method: impl Into<String>) -> Self {
        self.method = Some(method.into());
        self
    }

    /// Attaches a target URL or CONNECT authority.
    #[must_use]
    pub fn with_url(mut self, url: impl Into<String>) -> Self {
        self.url = Some(url.into());
        self
    }

    /// Attaches a normalized target hostname.
    #[must_use]
    pub fn with_host(mut self, host: impl Into<String>) -> Self {
        self.host = Some(host.into());
        self
    }

    /// Attaches a CDP flattened `sessionId`.
    #[must_use]
    pub fn with_session_id(mut self, session_id: impl Into<String>) -> Self {
        self.session_id = Some(session_id.into());
        self
    }

    /// Attaches an HTTP status code.
    #[must_use]
    pub fn with_status(mut self, status: u16) -> Self {
        self.status = Some(status);
        self
    }
}

/// Sink for structured audit events produced by `EgressProxy` and `CdpProxy`.
pub trait AuditSink: Send + Sync {
    /// Records one audit event without blocking or panicking.
    fn record(&self, event: AuditEvent);
}

/// Discard sink for benchmarks or headless callers that do not collect logs.
#[derive(Debug, Default)]
pub struct NoopAuditSink;

impl AuditSink for NoopAuditSink {
    fn record(&self, _event: AuditEvent) {}
}

/// Emits every [`AuditEvent`] through `tracing` with structured fields so
/// `tracing-subscriber`'s JSON formatter writes valid JSONL audit lines.
#[derive(Debug, Default)]
pub struct TracingAuditSink;

impl AuditSink for TracingAuditSink {
    fn record(&self, event: AuditEvent) {
        let component = match event.component {
            AuditComponent::Egress => "egress",
            AuditComponent::Cdp => "cdp",
            AuditComponent::Webhook => "webhook",
        };
        let action = match event.action {
            AuditAction::Allow => "allow",
            AuditAction::Audit => "audit",
            AuditAction::Block => "block",
        };
        match event.action {
            AuditAction::Block => {
                tracing::warn!(
                    target: "browsesieve::audit",
                    timestamp_ms = event.timestamp_ms,
                    component,
                    action,
                    reason = %event.reason,
                    method = event.method.as_deref().unwrap_or(""),
                    url = event.url.as_deref().unwrap_or(""),
                    host = event.host.as_deref().unwrap_or(""),
                    session_id = event.session_id.as_deref().unwrap_or(""),
                    status = event.status.unwrap_or(0),
                    "browsesieve_audit"
                );
            }
            AuditAction::Audit | AuditAction::Allow => {
                tracing::info!(
                    target: "browsesieve::audit",
                    timestamp_ms = event.timestamp_ms,
                    component,
                    action,
                    reason = %event.reason,
                    method = event.method.as_deref().unwrap_or(""),
                    url = event.url.as_deref().unwrap_or(""),
                    host = event.host.as_deref().unwrap_or(""),
                    session_id = event.session_id.as_deref().unwrap_or(""),
                    status = event.status.unwrap_or(0),
                    "browsesieve_audit"
                );
            }
        }
    }
}

/// Thread-safe in-memory [`AuditSink`] for tests and embedded consumers.
#[derive(Debug, Default)]
pub struct MemoryAuditSink {
    events: Mutex<Vec<AuditEvent>>,
}

impl MemoryAuditSink {
    /// Creates an empty in-memory audit sink.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a snapshot of all recorded events in chronological order.
    #[must_use]
    pub fn snapshot(&self) -> Vec<AuditEvent> {
        match self.events.lock() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    /// Clears all recorded events.
    pub fn clear(&self) {
        match self.events.lock() {
            Ok(mut guard) => guard.clear(),
            Err(poisoned) => poisoned.into_inner().clear(),
        }
    }
}

impl AuditSink for MemoryAuditSink {
    fn record(&self, event: AuditEvent) {
        match self.events.lock() {
            Ok(mut guard) => guard.push(event),
            Err(poisoned) => poisoned.into_inner().push(event),
        }
    }
}

/// Extension hook disposition shared by Milestone 2 egress and CDP seams.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HookDecision {
    /// Permit the operation to proceed.
    Allow,
    /// Permit the operation and record an explicit `audit` event.
    Audit {
        /// Machine-readable audit reason.
        reason: String,
    },
    /// Deny the operation fail-closed.
    Deny {
        /// Machine-readable denial reason.
        reason: String,
    },
}
