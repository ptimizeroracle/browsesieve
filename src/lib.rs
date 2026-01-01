#![forbid(unsafe_code)]
//! `browsesieve` — Deterministic Same-Origin Policy & Egress Firewall for
//! Browser Agents.
//!
//! Combines two fail-closed local chokepoints inside one static Rust binary:
//! 1. [`egress_proxy`]: HTTP/1.1 + WebSocket + CONNECT egress proxy with strict
//!    RFC URL/authority validation, single-lookup post-DNS 22-CIDR + self-port
//!    SSRF blocking, and redirect-safe origin enforcement.
//! 2. [`cdp_proxy`]: Unified HTTP `/json/*` discovery rewriter and CDP WebSocket
//!    multiplexer with zero `Fetch.enable` injection and deterministic escape-method
//!    gating across flattened `Target` sessions and nested `Target.sendMessageToTarget`.

pub mod audit;
pub mod cdp_proxy;
pub mod config;
pub mod egress_proxy;

pub use audit::{
    AuditAction, AuditComponent, AuditEvent, AuditSink, HookDecision, MemoryAuditSink,
    NoopAuditSink, TracingAuditSink,
};
pub use cdp_proxy::{CdpError, CdpHook, CdpProxy, CdpProxyHandle, NoopCdpHook, UpstreamCdp};
pub use config::{ConfigError, PolicyConfig};
pub use egress_proxy::{
    EgressError, EgressHook, EgressOptions, EgressProxy, EgressProxyHandle, HostResolver,
    NoopEgressHook, SystemHostResolver,
};
