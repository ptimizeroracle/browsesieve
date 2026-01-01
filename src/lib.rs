#![forbid(unsafe_code)]
//! `browsesieve` — Deterministic Same-Origin Policy & Egress Firewall for
//! Browser Agents.
//!
//! Combines two fail-closed local chokepoints inside one static Rust binary:
//! 1. [`egress_proxy`]: HTTP/1.1 + WebSocket + CONNECT egress proxy with strict
//!    RFC URL/authority validation, single-lookup post-DNS 22-CIDR + self-port
//!    SSRF blocking, redirect-safe origin enforcement, and pre-connect bounded
//!    4 MiB payload inspection.
//! 2. [`cdp_proxy`]: Unified HTTP `/json/*` discovery rewriter and passive CDP
//!    WebSocket multiplexer with zero `Fetch.enable` or synthetic RPC injection
//!    and deterministic escape-method gating.
//! 3. [`taint_engine`], [`canary`], and [`dom_hygiene`]: Fixed-capacity
//!    `<= 2 KB` cross-tab taint kernel (with Kani proofs + independent oracle),
//!    six-encoding canary leak scanner, and deterministic Unicode + hidden-CSS
//!    DOM hygiene with WCAG `sr-only` / visible-only `role="dialog"` whitelists.
//! 4. [`webhook`] and [`redteam`]: Optional fail-closed HTTP/1.1 external
//!    approval webhook client (disabled by default, zero TLS/ML crates) and
//!    self-contained in-process 3-exploit red-team self-test suite.

pub mod audit;
pub mod canary;
pub mod cdp_proxy;
pub mod config;
pub mod dom_hygiene;
pub mod egress_proxy;
pub mod redteam;
pub mod taint_engine;
pub mod webhook;

pub use audit::{
    AuditAction, AuditComponent, AuditEvent, AuditSink, HookDecision, MemoryAuditSink,
    NoopAuditSink, TracingAuditSink,
};
pub use canary::{CanaryEncoding, CanaryMatch, CanaryScanner};
pub use cdp_proxy::{
    rewrite_discovery_json, rewrite_discovery_json_for_authority, validate_public_authority,
    CdpError, CdpHook, CdpProxy, CdpProxyHandle, NoopCdpHook, UpstreamCdp,
};
pub use config::{ConfigError, OriginTier, PolicyConfig, WebhookConfig};
pub use dom_hygiene::{
    audit_or_strip_dom_snapshot, sanitize_ax_tree_json, sanitize_unicode_text, DomHygieneReport,
    HiddenProseFinding, ParsedDomSnapshot,
};
pub use egress_proxy::{
    EgressError, EgressHook, EgressOptions, EgressProxy, EgressProxyHandle, HostResolveRule,
    HostResolver, NoopEgressHook, OverrideHostResolver, ResolveRuleError, SystemHostResolver,
};
pub use redteam::{run_redteam_suite, RedteamCaseResult, RedteamCheck, RedteamReport};
pub use taint_engine::{
    fingerprint_origin, HttpVerb, KernelPolicy, SessionFirewall, TaintDecision, TaintDenyReason,
    TaintEvent, TaintEventKind, TaintKernel, TaintSession,
};
pub use webhook::{WebhookClient, WebhookError, WebhookOutcome, WebhookRequest};
