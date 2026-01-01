//! Fixed-capacity, zero-allocation `#![forbid(unsafe_code)]` cross-tab taint
//! state machine, independent declarative oracle, Kani proof harnesses, and
//! dual-chokepoint [`SessionFirewall`] (BS-008).
//!
//! # Formal Verification Architecture
//! - [`TaintKernel`] is strictly pure, stack-only, integer-interned, and
//!   isolated from async I/O, strings, and hash maps so Kani/CBMC verifies it
//!   without SAT blowup.
//! - [`TaintSession`] (`TaintKernel<4, 16, 16>`) is compile-time asserted to
//!   occupy `<= 2,048` bytes with zero heap allocations and `< 0.2 ms` step
//!   evaluation latency.
//! - **Temporal convention (`t = 0`):** Strong-past (DejaVu / MFOTL): prior to
//!   event `0`, no origin has been read (`was_tainted == false` at `t = 0`),
//!   and `Once` taint flags grow monotonically across accepted transitions.
//! - **Fail-closed capacity saturation:** Exceeding `MAX_CTX`, `MAX_TABS`, or
//!   `MAX_PROV` (16 distinct tainting origins) permanently latches
//!   `overflow = true` and returns [`TaintDecision::Deny`] with
//!   [`TaintDenyReason::CapacityExhausted`]. Prior provenance entries are never
//!   evicted via LRU or FIFO.
//! - **Headless M2 defaults:** Both [`TaintAction::Prompt`] and
//!   [`TaintAction::Webhook`] fail closed until Milestone 3 interactive
//!   approval handlers (BS-013) land.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use http::HeaderMap;
use serde_json::Value;

use crate::audit::{AuditAction, AuditComponent, AuditEvent, AuditSink, HookDecision};
use crate::canary::{CanaryMatch, CanaryScanner};
use crate::cdp_proxy::{CdpCommandContext, CdpHook};
use crate::config::{CdpGateMode, OriginTier, PolicyConfig, TaintAction};
use crate::dom_hygiene::{
    audit_or_strip_dom_snapshot, sanitize_ax_tree_json, DomHygieneReport, ParsedDomSnapshot,
};
use crate::egress_proxy::{
    parse_http_url, EgressConnectContext, EgressHook, EgressRedirectContext, EgressRequestContext,
    EgressResponseContext,
};
use crate::webhook::{WebhookClient, WebhookOutcome, WebhookRequest};

/// Context has read DOM/AXTree/HTTP content from an `UntrustedExternal` origin.
pub const TAINT_FLAG_READ_UNTRUSTED: u32 = 1 << 0;

/// Context has read DOM/AXTree/HTTP content from a configured `ugc_paths` route.
pub const TAINT_FLAG_READ_UGC: u32 = 1 << 1;

/// Context has interacted with a `TrustedSensitive` origin.
pub const TAINT_FLAG_OBSERVED_SENSITIVE: u32 = 1 << 2;

/// Context has executed at least one state-changing HTTP write (`POST`/`PUT`/`DELETE`/`PATCH`).
pub const TAINT_FLAG_WRITTEN_SAME_ORIGIN: u32 = 1 << 3;

/// Default maximum browser contexts tracked simultaneously in [`TaintSession`].
pub const DEFAULT_MAX_CTX: usize = 4;

/// Default non-evicting tainting-origin provenance capacity per context (BS-008).
pub const DEFAULT_MAX_PROV: usize = 16;

/// Default maximum tracked tabs per browser context in [`TaintSession`].
pub const DEFAULT_MAX_TABS: usize = 16;

/// Maximum pending in-flight CDP requests retained per connection for passive correlation.
const MAX_PENDING_CDP_REQUESTS: usize = 256;

/// Maximum cached [`ParsedDomSnapshot`] entries retained across active tabs.
const MAX_CACHED_DOM_SNAPSHOTS: usize = 32;

/// Maximum recursion depth when unwrapping upstream `Target.receivedMessageFromTarget`
/// envelopes, matching `MAX_CDP_NESTING_DEPTH` in `cdp_proxy` (SEC-05).
const MAX_CDP_UPSTREAM_NESTING_DEPTH: usize = 4;

/// Kind of security-relevant browser or network event fed into [`TaintKernel::step`].
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(kani), derive(Debug))]
#[repr(u8)]
pub enum TaintEventKind {
    /// Reading DOM, AXTree, or snapshot content from a tab/origin.
    ReadDomOrAxTree = 0,
    /// Top-level or frame navigation (`Page.navigate` or document navigation).
    Navigate = 1,
    /// Egress HTTP/WS/CONNECT request observed on the egress chokepoint.
    HttpRequest = 2,
    /// Script execution via CDP (`Runtime.evaluate`, `Runtime.callFunctionOn`, etc.).
    ScriptEval = 3,
}

/// Coarse HTTP verb class separating read-only loads from state-changing writes.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(kani), derive(Debug))]
#[repr(u8)]
pub enum HttpVerb {
    /// Read-only method (`GET`, `HEAD`, `OPTIONS`).
    Read = 0,
    /// State-changing mutation (`POST`, `PUT`, `DELETE`, `PATCH`).
    Write = 1,
    /// Layer-4 HTTPS tunnel establishment (`CONNECT`).
    Connect = 2,
    /// Non-HTTP / CDP-only event.
    Other = 3,
}

/// Integer-interned event evaluated by [`TaintKernel::step`].
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(kani), derive(Debug))]
pub struct TaintEvent {
    /// BrowserContext identifier (`0` = default context).
    pub ctx_id: u32,
    /// Tab / target identifier within `ctx_id`.
    pub tab_id: u32,
    /// Deterministic 64-bit origin fingerprint.
    pub origin_id: u64,
    /// Trust tier assigned to `origin_id`.
    pub tier: OriginTier,
    /// Event kind (read, navigate, HTTP request, script eval).
    pub kind: TaintEventKind,
    /// Coarse HTTP verb class.
    pub verb: HttpVerb,
    /// Byte length of the URL query string (excluding leading `?` if none).
    pub query_bytes: u32,
    /// `true` when the path matches `origins.ugc_paths`.
    pub is_ugc_path: bool,
    /// `true` when targeting an OAuth IdP or static CDN read exemption.
    pub is_cdn_or_oauth_read: bool,
    /// `true` when this `TrustedSensitive` origin is explicitly allowlisted for tainted nav.
    pub is_allowlisted_sensitive: bool,
}

/// Pure policy knobs consumed by [`TaintKernel`].
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(kani), derive(Debug))]
pub struct KernelPolicy {
    /// Maximum query-string byte length permitted while tainted (`1..=65536`).
    pub max_tainted_query_bytes: u32,
    /// Policy action for tainted cross-origin writes (Prompt/Webhook fail closed in M2).
    pub on_tainted_cross_origin_write: TaintAction,
    /// Policy action for tainted navigations to `TrustedSensitive` (Prompt/Webhook fail closed in M2).
    pub on_tainted_sensitive_nav: TaintAction,
    /// Whether `ScriptEval` fails closed while tainted.
    pub deny_tainted_script_eval: bool,
}

impl Default for KernelPolicy {
    fn default() -> Self {
        Self {
            max_tainted_query_bytes: 512,
            on_tainted_cross_origin_write: TaintAction::Deny,
            on_tainted_sensitive_nav: TaintAction::Prompt,
            deny_tainted_script_eval: true,
        }
    }
}

impl KernelPolicy {
    /// Derives a pure [`KernelPolicy`] from a validated [`PolicyConfig`].
    #[must_use]
    pub fn from_policy_config(config: &PolicyConfig) -> Self {
        let max_q = u32::try_from(config.taint.max_tainted_query_bytes).unwrap_or(u32::MAX);
        // Script evaluation fails closed when tainted unless explicitly set to `allow`.
        let deny_eval = config.cdp_gates.runtime_evaluate != CdpGateMode::Allow
            || config.cdp_gates.runtime_call_function_on != CdpGateMode::Allow;
        Self {
            max_tainted_query_bytes: max_q,
            on_tainted_cross_origin_write: config.taint.on_tainted_cross_origin_write,
            on_tainted_sensitive_nav: config.taint.on_tainted_sensitive_nav,
            deny_tainted_script_eval: deny_eval,
        }
    }
}

/// Machine-readable denial reason returned by [`TaintKernel::step`].
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(kani), derive(Debug))]
#[repr(u8)]
pub enum TaintDenyReason {
    /// Fixed capacity (`MAX_CTX`, `MAX_TABS`, or `MAX_PROV`) was exhausted; permanently latched.
    CapacityExhausted = 0,
    /// Tainted session attempted a cross-origin or untrusted state-changing HTTP write.
    TaintedCrossOriginWrite = 1,
    /// Tainted session attempted a same-origin write after reading a UGC path on that origin.
    TaintedSameOriginUgcWrite = 2,
    /// Tainted session attempted to navigate into a non-allowlisted `TrustedSensitive` origin.
    TaintedSensitiveNav = 3,
    /// Tainted session attempted a navigation or request exceeding `max_tainted_query_bytes`.
    TaintedOversizedQuery = 4,
    /// Tainted session attempted `Runtime.evaluate` / script execution.
    TaintedScriptEval = 5,
}

impl TaintDenyReason {
    /// Canonical snake_case audit reason string.
    #[must_use]
    pub const fn as_code(self) -> &'static str {
        match self {
            Self::CapacityExhausted => "taint_capacity_exhausted",
            Self::TaintedCrossOriginWrite => "tainted_cross_origin_write",
            Self::TaintedSameOriginUgcWrite => "tainted_same_origin_ugc_write",
            Self::TaintedSensitiveNav => "tainted_sensitive_nav",
            Self::TaintedOversizedQuery => "tainted_oversized_query",
            Self::TaintedScriptEval => "tainted_script_eval",
        }
    }
}

/// Verdict returned by [`TaintKernel::step`].
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(kani), derive(Debug))]
pub enum TaintDecision {
    /// Transition satisfied all taint invariants.
    Allow,
    /// Transition was denied fail-closed.
    Deny(TaintDenyReason),
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(kani), derive(Debug))]
struct TabSlot {
    origin_id: u64,
    tab_id: u32,
    tier: OriginTier,
    saw_ugc_read: bool,
    saw_write: bool,
    occupied: bool,
}

impl TabSlot {
    const EMPTY: Self = Self {
        origin_id: 0,
        tab_id: 0,
        tier: OriginTier::UntrustedExternal,
        saw_ugc_read: false,
        saw_write: false,
        occupied: false,
    };
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(kani), derive(Debug))]
struct ContextSlot<const MAX_PROV: usize, const MAX_TABS: usize> {
    prov_origins: [u64; MAX_PROV],
    tabs: [TabSlot; MAX_TABS],
    ctx_id: u32,
    taint_flags: u32,
    prov_len: u8,
    tab_len: u8,
    active: bool,
}

impl<const MAX_PROV: usize, const MAX_TABS: usize> ContextSlot<MAX_PROV, MAX_TABS> {
    const EMPTY: Self = Self {
        prov_origins: [0; MAX_PROV],
        tabs: [TabSlot::EMPTY; MAX_TABS],
        ctx_id: 0,
        taint_flags: 0,
        prov_len: 0,
        tab_len: 0,
        active: false,
    };
}

/// Stack-only, zero-allocation, fail-closed cross-tab taint kernel.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(kani), derive(Debug))]
pub struct TaintKernel<const MAX_CTX: usize, const MAX_PROV: usize, const MAX_TABS: usize> {
    contexts: [ContextSlot<MAX_PROV, MAX_TABS>; MAX_CTX],
    step_count: u64,
    policy: KernelPolicy,
    ctx_len: u8,
    overflow: bool,
}

/// Production `<= 2 KB` per-session cross-tab taint state machine.
pub type TaintSession = TaintKernel<DEFAULT_MAX_CTX, DEFAULT_MAX_PROV, DEFAULT_MAX_TABS>;

// INV-02 compile-time memory budget proof: TaintSession MUST fit inside 2,048 bytes on stack.
const _: () = assert!(core::mem::size_of::<TaintSession>() <= 2048);

impl<const MAX_CTX: usize, const MAX_PROV: usize, const MAX_TABS: usize>
    TaintKernel<MAX_CTX, MAX_PROV, MAX_TABS>
{
    /// Constructs a clean `t = 0` taint kernel with zero active contexts and
    /// `overflow = false`.
    #[must_use]
    pub const fn new(policy: KernelPolicy) -> Self {
        Self {
            contexts: [ContextSlot::EMPTY; MAX_CTX],
            step_count: 0,
            policy,
            ctx_len: 0,
            overflow: false,
        }
    }

    /// Returns `true` if fixed capacity was ever exceeded (permanently latched).
    #[must_use]
    pub const fn is_overflowed(&self) -> bool {
        self.overflow
    }

    /// Total number of accepted transitions processed since `t = 0`.
    #[must_use]
    pub const fn step_count(&self) -> u64 {
        self.step_count
    }

    /// Number of active browser contexts currently tracked.
    #[must_use]
    pub const fn active_context_count(&self) -> usize {
        self.ctx_len as usize
    }

    /// Returns the `taint_flags` bitmask for `ctx_id` (or `0` if not yet seen).
    #[must_use]
    pub fn context_taint_flags(&self, ctx_id: u32) -> u32 {
        let mut i = 0usize;
        let len = self.ctx_len as usize;
        while i < len {
            if self.contexts[i].active && self.contexts[i].ctx_id == ctx_id {
                return self.contexts[i].taint_flags;
            }
            i += 1;
        }
        0
    }

    /// Returns the recorded tainting provenance count for `ctx_id`.
    #[must_use]
    pub fn context_provenance_len(&self, ctx_id: u32) -> usize {
        let mut i = 0usize;
        let len = self.ctx_len as usize;
        while i < len {
            if self.contexts[i].active && self.contexts[i].ctx_id == ctx_id {
                return self.contexts[i].prov_len as usize;
            }
            i += 1;
        }
        0
    }

    /// Returns `true` if `origin_id` is recorded in `ctx_id`'s non-evicting
    /// provenance table.
    #[must_use]
    pub fn context_has_provenance(&self, ctx_id: u32, origin_id: u64) -> bool {
        let mut i = 0usize;
        let len = self.ctx_len as usize;
        while i < len {
            if self.contexts[i].active && self.contexts[i].ctx_id == ctx_id {
                let plen = self.contexts[i].prov_len as usize;
                let mut p = 0usize;
                while p < plen {
                    if self.contexts[i].prov_origins[p] == origin_id {
                        return true;
                    }
                    p += 1;
                }
                return false;
            }
            i += 1;
        }
        false
    }

    /// Returns the tracked tab count for `ctx_id`.
    #[must_use]
    pub fn context_tab_len(&self, ctx_id: u32) -> usize {
        let mut i = 0usize;
        let len = self.ctx_len as usize;
        while i < len {
            if self.contexts[i].active && self.contexts[i].ctx_id == ctx_id {
                return self.contexts[i].tab_len as usize;
            }
            i += 1;
        }
        0
    }

    /// Returns `true` if any active browser context carries `TAINT_FLAG_READ_UNTRUSTED`
    /// or `TAINT_FLAG_READ_UGC`.
    #[must_use]
    pub fn is_any_context_tainted(&self) -> bool {
        let mut i = 0usize;
        let len = self.ctx_len as usize;
        while i < len {
            if self.contexts[i].active
                && (self.contexts[i].taint_flags
                    & (TAINT_FLAG_READ_UNTRUSTED | TAINT_FLAG_READ_UGC))
                    != 0
            {
                return true;
            }
            i += 1;
        }
        false
    }

    /// Copies the active `ctx_id` list into `out`, returning how many were written.
    pub fn active_context_ids(&self, out: &mut [u32]) -> usize {
        let len = self.ctx_len as usize;
        let mut written = 0usize;
        let mut i = 0usize;
        while i < len && written < out.len() {
            if self.contexts[i].active {
                out[written] = self.contexts[i].ctx_id;
                written += 1;
            }
            i += 1;
        }
        written
    }

    /// Registers a `BrowserContext` slot in the fixed-capacity table without
    /// mutating taint flags or tabs, latching overflow fail-closed if capacity
    /// is exceeded.
    pub fn register_context(&mut self, ctx_id: u32) -> TaintDecision {
        if self.overflow {
            return TaintDecision::Deny(TaintDenyReason::CapacityExhausted);
        }
        let clen = self.ctx_len as usize;
        let mut ci = 0usize;
        while ci < clen {
            if self.contexts[ci].active && self.contexts[ci].ctx_id == ctx_id {
                return TaintDecision::Allow;
            }
            ci += 1;
        }
        if clen >= MAX_CTX {
            self.overflow = true;
            return TaintDecision::Deny(TaintDenyReason::CapacityExhausted);
        }
        self.contexts[clen] = ContextSlot::EMPTY;
        self.contexts[clen].active = true;
        self.contexts[clen].ctx_id = ctx_id;
        self.ctx_len = (clen + 1) as u8;
        TaintDecision::Allow
    }

    /// Evaluates one event `ev` under exact strong-past `t = 0` temporal
    /// semantics and updates per-context state fail-closed.
    pub fn step(&mut self, ev: TaintEvent) -> TaintDecision {
        // Step 0: Permanent fail-closed capacity latch.
        if self.overflow {
            return TaintDecision::Deny(TaintDenyReason::CapacityExhausted);
        }

        // Step 1: Locate or allocate BrowserContext slot (never evict).
        let mut ctx_idx: Option<usize> = None;
        let clen = self.ctx_len as usize;
        let mut ci = 0usize;
        while ci < clen {
            if self.contexts[ci].active && self.contexts[ci].ctx_id == ev.ctx_id {
                ctx_idx = Some(ci);
                break;
            }
            ci += 1;
        }
        let ctx_idx = match ctx_idx {
            Some(idx) => idx,
            None => {
                if clen >= MAX_CTX {
                    self.overflow = true;
                    return TaintDecision::Deny(TaintDenyReason::CapacityExhausted);
                }
                self.contexts[clen] = ContextSlot::EMPTY;
                self.contexts[clen].active = true;
                self.contexts[clen].ctx_id = ev.ctx_id;
                self.ctx_len = (clen + 1) as u8;
                clen
            }
        };

        // Step 2: Locate or allocate Tab slot inside ctx_idx (never evict).
        let mut tab_idx: Option<usize> = None;
        let tlen = self.contexts[ctx_idx].tab_len as usize;
        let mut ti = 0usize;
        while ti < tlen {
            if self.contexts[ctx_idx].tabs[ti].occupied
                && self.contexts[ctx_idx].tabs[ti].tab_id == ev.tab_id
            {
                tab_idx = Some(ti);
                break;
            }
            ti += 1;
        }
        let (tab_idx, prev_tab_origin) = match tab_idx {
            Some(idx) => (idx, Some(self.contexts[ctx_idx].tabs[idx].origin_id)),
            None => {
                if tlen >= MAX_TABS {
                    self.overflow = true;
                    return TaintDecision::Deny(TaintDenyReason::CapacityExhausted);
                }
                self.contexts[ctx_idx].tabs[tlen] = TabSlot {
                    origin_id: ev.origin_id,
                    tab_id: ev.tab_id,
                    tier: ev.tier,
                    saw_ugc_read: false,
                    saw_write: false,
                    occupied: true,
                };
                self.contexts[ctx_idx].tab_len = (tlen + 1) as u8;
                (tlen, None)
            }
        };

        // Step 3: Evaluate pre-existing taint state (strong-past: false at t = 0).
        let flags = self.contexts[ctx_idx].taint_flags;
        let was_untrusted = (flags & TAINT_FLAG_READ_UNTRUSTED) != 0;
        let was_ugc = (flags & TAINT_FLAG_READ_UGC) != 0;
        let was_tainted = self.step_count > 0 && (was_untrusted || was_ugc);

        // OAuth/CDN exemptions apply to read-only HTTP verbs and HTTPS CONNECT
        // subresource/IdP tunnels — NEVER to state-changing HttpVerb::Write (F-002).
        let cdn_oauth_read_exempt =
            ev.is_cdn_or_oauth_read && matches!(ev.verb, HttpVerb::Read | HttpVerb::Connect);

        // Step 4: Enforce deterministic security rules when context is tainted.
        // In headless M2, TaintAction::Deny, Prompt, and Webhook ALL fail closed.
        if was_tainted {
            if ev.kind == TaintEventKind::ScriptEval && self.policy.deny_tainted_script_eval {
                return TaintDecision::Deny(TaintDenyReason::TaintedScriptEval);
            }

            if ev.verb == HttpVerb::Write {
                let _action = self.policy.on_tainted_cross_origin_write;
                // Distinguish same-origin UGC-to-write from cross-origin/untrusted writes.
                let is_same_origin_ugc = !was_untrusted
                    && was_ugc
                    && prev_tab_origin == Some(ev.origin_id)
                    && ev.tier != OriginTier::UntrustedExternal;
                if is_same_origin_ugc {
                    return TaintDecision::Deny(TaintDenyReason::TaintedSameOriginUgcWrite);
                }
                return TaintDecision::Deny(TaintDenyReason::TaintedCrossOriginWrite);
            }

            if matches!(
                ev.kind,
                TaintEventKind::Navigate | TaintEventKind::HttpRequest
            ) && ev.tier == OriginTier::TrustedSensitive
                && !ev.is_allowlisted_sensitive
                && !cdn_oauth_read_exempt
            {
                let _action = self.policy.on_tainted_sensitive_nav;
                return TaintDecision::Deny(TaintDenyReason::TaintedSensitiveNav);
            }

            if matches!(
                ev.kind,
                TaintEventKind::Navigate | TaintEventKind::HttpRequest
            ) && ev.query_bytes > self.policy.max_tainted_query_bytes
                && !cdn_oauth_read_exempt
            {
                return TaintDecision::Deny(TaintDenyReason::TaintedOversizedQuery);
            }
        }

        // Step 5: Compute whether this accepted event introduces taint and check
        // non-evicting provenance capacity BEFORE mutating taint flags.
        let event_taints = matches!(
            ev.kind,
            TaintEventKind::ReadDomOrAxTree
                | TaintEventKind::Navigate
                | TaintEventKind::HttpRequest
        ) && (ev.tier == OriginTier::UntrustedExternal || ev.is_ugc_path)
            && !cdn_oauth_read_exempt;

        if event_taints {
            let plen = self.contexts[ctx_idx].prov_len as usize;
            let mut found = false;
            let mut pi = 0usize;
            while pi < plen {
                if self.contexts[ctx_idx].prov_origins[pi] == ev.origin_id {
                    found = true;
                    break;
                }
                pi += 1;
            }
            if !found {
                if plen >= MAX_PROV {
                    self.overflow = true;
                    return TaintDecision::Deny(TaintDenyReason::CapacityExhausted);
                }
                self.contexts[ctx_idx].prov_origins[plen] = ev.origin_id;
                self.contexts[ctx_idx].prov_len = (plen + 1) as u8;
            }
            if ev.tier == OriginTier::UntrustedExternal {
                self.contexts[ctx_idx].taint_flags |= TAINT_FLAG_READ_UNTRUSTED;
            }
            if ev.is_ugc_path {
                self.contexts[ctx_idx].taint_flags |= TAINT_FLAG_READ_UGC;
            }
        }

        if ev.tier == OriginTier::TrustedSensitive {
            self.contexts[ctx_idx].taint_flags |= TAINT_FLAG_OBSERVED_SENSITIVE;
        }
        if ev.verb == HttpVerb::Write {
            self.contexts[ctx_idx].taint_flags |= TAINT_FLAG_WRITTEN_SAME_ORIGIN;
            self.contexts[ctx_idx].tabs[tab_idx].saw_write = true;
        }
        if ev.is_ugc_path
            && matches!(
                ev.kind,
                TaintEventKind::ReadDomOrAxTree
                    | TaintEventKind::Navigate
                    | TaintEventKind::HttpRequest
            )
            && !cdn_oauth_read_exempt
        {
            self.contexts[ctx_idx].tabs[tab_idx].saw_ugc_read = true;
        }
        self.contexts[ctx_idx].tabs[tab_idx].origin_id = ev.origin_id;
        self.contexts[ctx_idx].tabs[tab_idx].tier = ev.tier;
        self.step_count = self.step_count.saturating_add(1);

        TaintDecision::Allow
    }

    /// Commits a webhook-approved transition into the fixed-capacity taint
    /// kernel fail-closed (F-003), leaving [`TaintKernel::step`] untouched.
    ///
    /// Performs the exact non-evicting context/tab/provenance allocations and
    /// taint-flag updates (`TAINT_FLAG_OBSERVED_SENSITIVE`,
    /// `TAINT_FLAG_READ_UNTRUSTED`, `TAINT_FLAG_READ_UGC`,
    /// `TAINT_FLAG_WRITTEN_SAME_ORIGIN`) while preserving [`Self::rep_invariant`].
    /// Permanently latches `overflow = true` and returns
    /// `TaintDecision::Deny(TaintDenyReason::CapacityExhausted)` if capacity
    /// saturates.
    pub fn record_approved_event(&mut self, ev: TaintEvent) -> TaintDecision {
        // Step 0: Permanent fail-closed capacity latch.
        if self.overflow {
            return TaintDecision::Deny(TaintDenyReason::CapacityExhausted);
        }

        // Step 1: Locate or allocate BrowserContext slot (never evict).
        let mut ctx_idx: Option<usize> = None;
        let clen = self.ctx_len as usize;
        let mut ci = 0usize;
        while ci < clen {
            if self.contexts[ci].active && self.contexts[ci].ctx_id == ev.ctx_id {
                ctx_idx = Some(ci);
                break;
            }
            ci += 1;
        }
        let ctx_idx = match ctx_idx {
            Some(idx) => idx,
            None => {
                if clen >= MAX_CTX {
                    self.overflow = true;
                    return TaintDecision::Deny(TaintDenyReason::CapacityExhausted);
                }
                self.contexts[clen] = ContextSlot::EMPTY;
                self.contexts[clen].active = true;
                self.contexts[clen].ctx_id = ev.ctx_id;
                self.ctx_len = (clen + 1) as u8;
                clen
            }
        };

        // Step 2: Locate or allocate Tab slot inside ctx_idx (never evict).
        let mut tab_idx: Option<usize> = None;
        let tlen = self.contexts[ctx_idx].tab_len as usize;
        let mut ti = 0usize;
        while ti < tlen {
            if self.contexts[ctx_idx].tabs[ti].occupied
                && self.contexts[ctx_idx].tabs[ti].tab_id == ev.tab_id
            {
                tab_idx = Some(ti);
                break;
            }
            ti += 1;
        }
        let tab_idx = match tab_idx {
            Some(idx) => idx,
            None => {
                if tlen >= MAX_TABS {
                    self.overflow = true;
                    return TaintDecision::Deny(TaintDenyReason::CapacityExhausted);
                }
                self.contexts[ctx_idx].tabs[tlen] = TabSlot {
                    origin_id: ev.origin_id,
                    tab_id: ev.tab_id,
                    tier: ev.tier,
                    saw_ugc_read: false,
                    saw_write: false,
                    occupied: true,
                };
                self.contexts[ctx_idx].tab_len = (tlen + 1) as u8;
                tlen
            }
        };

        // Step 5: Record non-evicting provenance and taint/tab flags.
        let cdn_oauth_read_exempt =
            ev.is_cdn_or_oauth_read && matches!(ev.verb, HttpVerb::Read | HttpVerb::Connect);
        let event_taints = matches!(
            ev.kind,
            TaintEventKind::ReadDomOrAxTree
                | TaintEventKind::Navigate
                | TaintEventKind::HttpRequest
        ) && (ev.tier == OriginTier::UntrustedExternal || ev.is_ugc_path)
            && !cdn_oauth_read_exempt;

        if event_taints {
            let plen = self.contexts[ctx_idx].prov_len as usize;
            let mut found = false;
            let mut pi = 0usize;
            while pi < plen {
                if self.contexts[ctx_idx].prov_origins[pi] == ev.origin_id {
                    found = true;
                    break;
                }
                pi += 1;
            }
            if !found {
                if plen >= MAX_PROV {
                    self.overflow = true;
                    return TaintDecision::Deny(TaintDenyReason::CapacityExhausted);
                }
                self.contexts[ctx_idx].prov_origins[plen] = ev.origin_id;
                self.contexts[ctx_idx].prov_len = (plen + 1) as u8;
            }
            if ev.tier == OriginTier::UntrustedExternal {
                self.contexts[ctx_idx].taint_flags |= TAINT_FLAG_READ_UNTRUSTED;
            }
            if ev.is_ugc_path {
                self.contexts[ctx_idx].taint_flags |= TAINT_FLAG_READ_UGC;
            }
        }

        if ev.tier == OriginTier::TrustedSensitive {
            self.contexts[ctx_idx].taint_flags |= TAINT_FLAG_OBSERVED_SENSITIVE;
        }
        if ev.verb == HttpVerb::Write {
            self.contexts[ctx_idx].taint_flags |= TAINT_FLAG_WRITTEN_SAME_ORIGIN;
            self.contexts[ctx_idx].tabs[tab_idx].saw_write = true;
        }
        if ev.is_ugc_path
            && matches!(
                ev.kind,
                TaintEventKind::ReadDomOrAxTree
                    | TaintEventKind::Navigate
                    | TaintEventKind::HttpRequest
            )
            && !cdn_oauth_read_exempt
        {
            self.contexts[ctx_idx].tabs[tab_idx].saw_ugc_read = true;
        }
        self.contexts[ctx_idx].tabs[tab_idx].origin_id = ev.origin_id;
        self.contexts[ctx_idx].tabs[tab_idx].tier = ev.tier;
        self.step_count = self.step_count.saturating_add(1);

        TaintDecision::Allow
    }

    /// Representation invariant verified by Kani inductive harnesses and unit tests.
    #[cfg(any(kani, test))]
    pub(crate) fn rep_invariant(&self) -> bool {
        let clen = self.ctx_len as usize;
        if clen > MAX_CTX {
            return false;
        }
        let mut c = 0usize;
        while c < MAX_CTX {
            if c < clen {
                let slot = &self.contexts[c];
                if !slot.active {
                    return false;
                }
                let mut c2 = c + 1;
                while c2 < clen {
                    if self.contexts[c2].ctx_id == slot.ctx_id {
                        return false;
                    }
                    c2 += 1;
                }
                let plen = slot.prov_len as usize;
                let tlen = slot.tab_len as usize;
                if plen > MAX_PROV || tlen > MAX_TABS {
                    return false;
                }
                // Provenance origins must be unique within [0..plen).
                let mut p1 = 0usize;
                while p1 < plen {
                    let mut p2 = p1 + 1;
                    while p2 < plen {
                        if slot.prov_origins[p1] == slot.prov_origins[p2] {
                            return false;
                        }
                        p2 += 1;
                    }
                    p1 += 1;
                }
                // Tab slots must be occupied in [0..tlen) with unique tab_ids and empty after.
                let mut t1 = 0usize;
                while t1 < MAX_TABS {
                    if t1 < tlen {
                        if !slot.tabs[t1].occupied {
                            return false;
                        }
                        let mut t2 = t1 + 1;
                        while t2 < tlen {
                            if slot.tabs[t2].tab_id == slot.tabs[t1].tab_id {
                                return false;
                            }
                            t2 += 1;
                        }
                    } else if slot.tabs[t1].occupied {
                        return false;
                    }
                    t1 += 1;
                }
            } else if self.contexts[c].active {
                return false;
            }
            c += 1;
        }
        true
    }
}

/// Output of the independent zero-shared-code declarative specification oracle.
#[cfg(any(kani, test))]
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(kani), derive(Debug))]
pub struct OracleOutcome {
    /// Verdict for the final event in the evaluated trace.
    pub decision: TaintDecision,
    /// Resulting `taint_flags` of the final event's context.
    pub taint_flags: u32,
    /// Whether capacity overflow has latched anywhere in the trace prefix.
    pub overflow: bool,
}

/// Independent, unoptimized, zero-shared-code declarative trace oracle for
/// [`TaintKernel`] written directly from the formal specification (Proof Class 2).
///
/// Shares zero structs, methods, or helper functions with [`TaintKernel`].
#[cfg(any(kani, test))]
pub fn evaluate_trace_oracle<const MAX_CTX: usize, const MAX_PROV: usize, const MAX_TABS: usize>(
    trace: &[TaintEvent],
    cfg: KernelPolicy,
) -> OracleOutcome {
    if trace.is_empty() {
        return OracleOutcome {
            decision: TaintDecision::Allow,
            taint_flags: 0,
            overflow: false,
        };
    }

    // Fixed stack bound: compact under Kani (4) to keep CBMC SSA tight, larger under unit tests (64).
    #[cfg(kani)]
    const ORACLE_MAX_TRACE: usize = 4;
    #[cfg(not(kani))]
    const ORACLE_MAX_TRACE: usize = 64;
    let n = trace.len();
    debug_assert!(n <= ORACLE_MAX_TRACE);

    let mut accepted = [false; ORACLE_MAX_TRACE];
    let mut ctx_allocated_at = [false; ORACLE_MAX_TRACE];
    let mut tab_allocated_at = [false; ORACLE_MAX_TRACE];
    let mut overflow_latched = false;
    let mut last_decision = TaintDecision::Allow;

    let mut i = 0usize;
    while i < n {
        let ev = trace[i];

        if overflow_latched {
            last_decision = TaintDecision::Deny(TaintDenyReason::CapacityExhausted);
            i += 1;
            continue;
        }

        // Declarative count of distinct previously allocated contexts up to i-1.
        let mut seen_ctx = false;
        let mut distinct_ctxs = 0usize;
        let mut j = 0usize;
        while j < i {
            if ctx_allocated_at[j] {
                if trace[j].ctx_id == ev.ctx_id {
                    seen_ctx = true;
                }
                // Count first allocation occurrence of each ctx_id.
                let mut dup = false;
                let mut k = 0usize;
                while k < j {
                    if ctx_allocated_at[k] && trace[k].ctx_id == trace[j].ctx_id {
                        dup = true;
                        break;
                    }
                    k += 1;
                }
                if !dup {
                    distinct_ctxs += 1;
                }
            }
            j += 1;
        }
        if !seen_ctx {
            if distinct_ctxs >= MAX_CTX {
                overflow_latched = true;
                last_decision = TaintDecision::Deny(TaintDenyReason::CapacityExhausted);
                i += 1;
                continue;
            }
            ctx_allocated_at[i] = true;
        } else {
            ctx_allocated_at[i] = true;
        }

        // Declarative check of distinct previously allocated tabs within ev.ctx_id.
        let mut seen_tab = false;
        let mut distinct_tabs = 0usize;
        let mut prev_tab_origin: Option<u64> = None;
        let mut j2 = 0usize;
        while j2 < i {
            if tab_allocated_at[j2] && trace[j2].ctx_id == ev.ctx_id {
                if trace[j2].tab_id == ev.tab_id {
                    seen_tab = true;
                    // Most recent origin of this tab: initial allocation or accepted step.
                    if accepted[j2] || prev_tab_origin.is_none() {
                        prev_tab_origin = Some(trace[j2].origin_id);
                    }
                }
                let mut dup = false;
                let mut k = 0usize;
                while k < j2 {
                    if tab_allocated_at[k]
                        && trace[k].ctx_id == ev.ctx_id
                        && trace[k].tab_id == trace[j2].tab_id
                    {
                        dup = true;
                        break;
                    }
                    k += 1;
                }
                if !dup {
                    distinct_tabs += 1;
                }
            }
            j2 += 1;
        }
        if !seen_tab && distinct_tabs >= MAX_TABS {
            overflow_latched = true;
            last_decision = TaintDecision::Deny(TaintDenyReason::CapacityExhausted);
            i += 1;
            continue;
        }
        tab_allocated_at[i] = true;

        // Quantify past accepted events in [0..i) for Once(Untrusted) and Once(UGC)
        // under explicit t = 0 strong-past convention (empty quantifier at i == 0).
        let mut prior_untrusted = false;
        let mut prior_ugc = false;
        let mut any_accepted = false;
        let mut j3 = 0usize;
        while j3 < i {
            if accepted[j3] {
                any_accepted = true;
                if trace[j3].ctx_id == ev.ctx_id {
                    let pj = trace[j3];
                    let pj_exempt = pj.is_cdn_or_oauth_read
                        && matches!(pj.verb, HttpVerb::Read | HttpVerb::Connect);
                    let pj_read_or_nav = matches!(
                        pj.kind,
                        TaintEventKind::ReadDomOrAxTree
                            | TaintEventKind::Navigate
                            | TaintEventKind::HttpRequest
                    );
                    if pj_read_or_nav && !pj_exempt {
                        if pj.tier == OriginTier::UntrustedExternal {
                            prior_untrusted = true;
                        }
                        if pj.is_ugc_path {
                            prior_ugc = true;
                        }
                    }
                }
            }
            j3 += 1;
        }

        let tainted_before = any_accepted && (prior_untrusted || prior_ugc);
        let exempt_read =
            ev.is_cdn_or_oauth_read && matches!(ev.verb, HttpVerb::Read | HttpVerb::Connect);

        if tainted_before {
            if ev.kind == TaintEventKind::ScriptEval && cfg.deny_tainted_script_eval {
                last_decision = TaintDecision::Deny(TaintDenyReason::TaintedScriptEval);
                i += 1;
                continue;
            }
            if ev.verb == HttpVerb::Write {
                let same_origin_ugc = !prior_untrusted
                    && prior_ugc
                    && prev_tab_origin == Some(ev.origin_id)
                    && ev.tier != OriginTier::UntrustedExternal;
                last_decision = if same_origin_ugc {
                    TaintDecision::Deny(TaintDenyReason::TaintedSameOriginUgcWrite)
                } else {
                    TaintDecision::Deny(TaintDenyReason::TaintedCrossOriginWrite)
                };
                i += 1;
                continue;
            }
            if matches!(
                ev.kind,
                TaintEventKind::Navigate | TaintEventKind::HttpRequest
            ) && ev.tier == OriginTier::TrustedSensitive
                && !ev.is_allowlisted_sensitive
                && !exempt_read
            {
                last_decision = TaintDecision::Deny(TaintDenyReason::TaintedSensitiveNav);
                i += 1;
                continue;
            }
            if matches!(
                ev.kind,
                TaintEventKind::Navigate | TaintEventKind::HttpRequest
            ) && ev.query_bytes > cfg.max_tainted_query_bytes
                && !exempt_read
            {
                last_decision = TaintDecision::Deny(TaintDenyReason::TaintedOversizedQuery);
                i += 1;
                continue;
            }
        }

        // Check non-evicting provenance capacity if this event taints.
        let taints_now = matches!(
            ev.kind,
            TaintEventKind::ReadDomOrAxTree
                | TaintEventKind::Navigate
                | TaintEventKind::HttpRequest
        ) && (ev.tier == OriginTier::UntrustedExternal || ev.is_ugc_path)
            && !exempt_read;

        if taints_now {
            let mut already_in_prov = false;
            let mut distinct_prov = 0usize;
            let mut j4 = 0usize;
            while j4 < i {
                if accepted[j4] && trace[j4].ctx_id == ev.ctx_id {
                    let pj = trace[j4];
                    let pj_exempt = pj.is_cdn_or_oauth_read
                        && matches!(pj.verb, HttpVerb::Read | HttpVerb::Connect);
                    let pj_taints = matches!(
                        pj.kind,
                        TaintEventKind::ReadDomOrAxTree
                            | TaintEventKind::Navigate
                            | TaintEventKind::HttpRequest
                    ) && (pj.tier == OriginTier::UntrustedExternal
                        || pj.is_ugc_path)
                        && !pj_exempt;
                    if pj_taints {
                        if pj.origin_id == ev.origin_id {
                            already_in_prov = true;
                        }
                        let mut dup = false;
                        let mut k = 0usize;
                        while k < j4 {
                            if accepted[k] && trace[k].ctx_id == ev.ctx_id {
                                let pk = trace[k];
                                let pk_exempt = pk.is_cdn_or_oauth_read
                                    && matches!(pk.verb, HttpVerb::Read | HttpVerb::Connect);
                                let pk_taints = matches!(
                                    pk.kind,
                                    TaintEventKind::ReadDomOrAxTree
                                        | TaintEventKind::Navigate
                                        | TaintEventKind::HttpRequest
                                ) && (pk.tier == OriginTier::UntrustedExternal
                                    || pk.is_ugc_path)
                                    && !pk_exempt;
                                if pk_taints && pk.origin_id == pj.origin_id {
                                    dup = true;
                                    break;
                                }
                            }
                            k += 1;
                        }
                        if !dup {
                            distinct_prov += 1;
                        }
                    }
                }
                j4 += 1;
            }
            if !already_in_prov && distinct_prov >= MAX_PROV {
                overflow_latched = true;
                last_decision = TaintDecision::Deny(TaintDenyReason::CapacityExhausted);
                i += 1;
                continue;
            }
        }

        accepted[i] = true;
        last_decision = TaintDecision::Allow;
        i += 1;
    }

    // Recompute final taint_flags of the final event's context declaratively over [0..n).
    let target_ctx = trace[n - 1].ctx_id;
    let mut final_flags = 0u32;
    let mut j = 0usize;
    while j < n {
        if accepted[j] && trace[j].ctx_id == target_ctx {
            let pj = trace[j];
            let pj_exempt =
                pj.is_cdn_or_oauth_read && matches!(pj.verb, HttpVerb::Read | HttpVerb::Connect);
            let pj_taints = matches!(
                pj.kind,
                TaintEventKind::ReadDomOrAxTree
                    | TaintEventKind::Navigate
                    | TaintEventKind::HttpRequest
            ) && !pj_exempt;
            if pj_taints && pj.tier == OriginTier::UntrustedExternal {
                final_flags |= TAINT_FLAG_READ_UNTRUSTED;
            }
            if pj_taints && pj.is_ugc_path {
                final_flags |= TAINT_FLAG_READ_UGC;
            }
            if pj.tier == OriginTier::TrustedSensitive {
                final_flags |= TAINT_FLAG_OBSERVED_SENSITIVE;
            }
            if pj.verb == HttpVerb::Write {
                final_flags |= TAINT_FLAG_WRITTEN_SAME_ORIGIN;
            }
        }
        j += 1;
    }

    OracleOutcome {
        decision: last_decision,
        taint_flags: final_flags,
        overflow: overflow_latched,
    }
}

/// Deterministic 64-bit FNV-1a origin fingerprint used to intern origins into
/// integer IDs before calling [`TaintKernel`].
#[must_use]
pub fn fingerprint_origin(scheme: &str, host: &str, port: u16) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in scheme.as_bytes() {
        hash ^= u64::from(b.to_ascii_lowercase());
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    for b in b"://" {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    for b in host.as_bytes() {
        hash ^= u64::from(b.to_ascii_lowercase());
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash ^= u64::from(b':');
    hash = hash.wrapping_mul(0x0100_0000_01b3);
    for b in port.to_be_bytes() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

#[derive(Debug, Clone)]
enum PendingCdpKind {
    GetFullAxTree,
    CaptureDomSnapshot { computed_styles: Vec<String> },
}

#[derive(Debug, Clone)]
struct CdpSessionMeta {
    /// Authentic `BrowserContext` integer ID resolved from upstream CDP metadata,
    /// or `None` when unattached (forcing conservative active-context taint join).
    ctx_id: Option<u32>,
    tab_id: u32,
    current_url: Option<String>,
}

struct FirewallState {
    kernel: TaintSession,
    canary: CanaryScanner,
    /// Maps string `browserContextId` / `Proxy-Authorization` context label -> integer `ctx_id`.
    ctx_intern: HashMap<String, u32>,
    next_ctx_id: u32,
    /// Maps `(conn_id, session_key)` -> `(ctx_id, tab_id, current_url)`.
    cdp_sessions: HashMap<(u64, String), CdpSessionMeta>,
    /// Maps `(conn_id, attached_sid)` -> CDP `targetId` for strict reply correlation (SEC-06).
    session_to_target: HashMap<(u64, String), String>,
    /// Maps CDP `targetId` -> integer `ctx_id` for `Target.sendMessageToTarget(targetId)`
    /// and `/devtools/page/<targetId>` context attribution (SEC-03).
    target_to_ctx: HashMap<String, u32>,
    /// Maps WebSocket `conn_id` opened on `/devtools/page/<targetId>` -> `targetId` (SEC-03).
    conn_page_target: HashMap<u64, String>,
    next_tab_id: u32,
    /// Passive correlation table `(conn_id, session_key, id_key) -> PendingCdpKind` (DD-02, SEC-06).
    pending_cdp: HashMap<(u64, String, String), PendingCdpKind>,
    /// Passively cached parsed DOMSnapshot per `(conn_id, session_key)` for AXTree correlation.
    cached_snapshots: HashMap<(u64, String), ParsedDomSnapshot>,
}

impl FirewallState {
    fn new(config: &PolicyConfig) -> Self {
        let mut canary = CanaryScanner::new();
        for seed in &config.taint.seed_canaries {
            let _ = canary.register_secret(seed, None);
        }
        let mut ctx_intern = HashMap::new();
        ctx_intern.insert("default".to_owned(), 0);
        Self {
            kernel: TaintSession::new(KernelPolicy::from_policy_config(config)),
            canary,
            ctx_intern,
            next_ctx_id: 1,
            cdp_sessions: HashMap::new(),
            session_to_target: HashMap::new(),
            target_to_ctx: HashMap::new(),
            conn_page_target: HashMap::new(),
            next_tab_id: 1,
            pending_cdp: HashMap::new(),
            cached_snapshots: HashMap::new(),
        }
    }

    fn intern_ctx(&mut self, label: &str) -> u32 {
        if let Some(&id) = self.ctx_intern.get(label) {
            return id;
        }
        let id = self.next_ctx_id;
        self.next_ctx_id = self.next_ctx_id.saturating_add(1);
        self.ctx_intern.insert(label.to_owned(), id);
        id
    }

    fn alloc_tab_id(&mut self) -> u32 {
        let tab_id = self.next_tab_id;
        self.next_tab_id = self.next_tab_id.saturating_add(1);
        tab_id
    }

    fn resolve_cdp_command_context(
        &self,
        conn_id: u64,
        ctx: &CdpCommandContext,
    ) -> (Option<u32>, u32, Option<String>) {
        let non_empty_sid = ctx.session_id.as_deref().filter(|s| !s.is_empty());
        let non_empty_tid = ctx.target_id.as_deref().filter(|t| !t.is_empty());

        // 1. Explicit `params.targetId` (e.g. Target.sendMessageToTarget): resolve
        //    `target_to_ctx` FIRST and fail closed to `None` (conservative join) if
        //    unmapped or if it disagrees with an accompanying session's ctx_id (SEC-04).
        //    Look up URL strictly from session_meta or `target:{tid}` (never `""`, SEC-06).
        if let Some(tid) = non_empty_tid {
            let target_ctx = self.target_to_ctx.get(tid).copied();
            let session_meta =
                non_empty_sid.and_then(|sid| self.cdp_sessions.get(&(conn_id, sid.to_owned())));
            let target_meta = self.cdp_sessions.get(&(conn_id, format!("target:{tid}")));
            let resolved_url = session_meta
                .and_then(|m| m.current_url.clone())
                .or_else(|| target_meta.and_then(|m| m.current_url.clone()));
            let resolved_tab = session_meta
                .map(|m| m.tab_id)
                .or_else(|| target_meta.map(|m| m.tab_id))
                .unwrap_or(0);
            let Some(t_cid) = target_ctx else {
                return (None, resolved_tab, resolved_url);
            };
            if let Some(meta) = session_meta {
                if let Some(s_cid) = meta.ctx_id {
                    if s_cid != t_cid {
                        // Conflicting sessionId vs targetId context: fail closed to conservative join.
                        return (None, meta.tab_id, resolved_url);
                    }
                }
                return (Some(t_cid), meta.tab_id, resolved_url);
            }
            return (Some(t_cid), resolved_tab, resolved_url);
        }

        // 2. Explicit non-empty flattened sessionId without an explicit targetId.
        if let Some(sid) = non_empty_sid {
            if let Some(meta) = self.cdp_sessions.get(&(conn_id, sid.to_owned())) {
                return (meta.ctx_id, meta.tab_id, meta.current_url.clone());
            }
            // Unmapped non-empty sessionId: NEVER cache a clean ctx_id = 0 here;
            // return None so conservative active-context join applies on every call (SEC-03).
            return (None, 0, None);
        }

        // 3. Empty/absent sessionId: resolve via direct `/devtools/page/<targetId>`
        //    WebSocket path (SEC-03).
        if let Some(page_tid) = self.conn_page_target.get(&conn_id) {
            let target_meta = self
                .cdp_sessions
                .get(&(conn_id, format!("target:{page_tid}")));
            let url = target_meta.and_then(|m| m.current_url.clone());
            let tab = target_meta.map(|m| m.tab_id).unwrap_or(0);
            if let Some(&cid) = self.target_to_ctx.get(page_tid) {
                return (Some(cid), tab, url);
            }
            return (None, tab, url);
        }

        // 4. Unresolved browser-level command: conservative active-context join.
        let url = self
            .cdp_sessions
            .get(&(conn_id, String::new()))
            .and_then(|m| m.current_url.clone());
        (None, 0, url)
    }
}

/// Shared dual-chokepoint security engine wired into both [`crate::CdpProxy`]
/// and [`crate::EgressProxy`] (DD-01, DD-02, DD-03, DD-04).
pub struct SessionFirewall {
    config: Arc<PolicyConfig>,
    audit: Arc<dyn AuditSink>,
    webhook: Option<Arc<WebhookClient>>,
    state: Mutex<FirewallState>,
}

struct PostAllowNavUpdate {
    conn_id: u64,
    sid: String,
    session_key: String,
    effective_tid: Option<String>,
    resolved_ctx_id: Option<u32>,
    url: String,
}

struct WebhookEscalation {
    webhook: Arc<WebhookClient>,
    request: WebhookRequest,
    approved_event: TaintEvent,
    explicit_ctx_id: Option<u32>,
    post_allow_nav: Option<PostAllowNavUpdate>,
}

enum SyncEvalOutcome {
    Final(HookDecision),
    EscalateToWebhook(Box<WebhookEscalation>),
}

/// Strictness order for conservative multi-context taint joins (F-002):
/// deterministic blocks (`CapacityExhausted`, `TaintedScriptEval`,
/// `TaintedOversizedQuery`) always outrank webhook-eligible denials, and
/// `TaintedCrossOriginWrite` outranks `TaintedSameOriginUgcWrite` and
/// `TaintedSensitiveNav`.
const fn deny_reason_priority(reason: TaintDenyReason) -> u8 {
    match reason {
        TaintDenyReason::CapacityExhausted => 5,
        TaintDenyReason::TaintedScriptEval => 4,
        TaintDenyReason::TaintedOversizedQuery => 3,
        TaintDenyReason::TaintedCrossOriginWrite => 2,
        TaintDenyReason::TaintedSameOriginUgcWrite => 1,
        TaintDenyReason::TaintedSensitiveNav => 1,
    }
}

impl SessionFirewall {
    /// Creates a new [`SessionFirewall`] seeded with `config.taint.seed_canaries`
    /// and sharing the crate's structured [`AuditSink`] (webhook disabled).
    #[must_use]
    pub fn new(config: Arc<PolicyConfig>, audit: Arc<dyn AuditSink>) -> Self {
        Self::with_webhook(config, audit, None)
    }

    /// Creates a new [`SessionFirewall`] with an optional validated
    /// [`WebhookClient`] for async approval escalation on webhook-eligible
    /// taint denials (BS-013, INV-03).
    #[must_use]
    pub fn with_webhook(
        config: Arc<PolicyConfig>,
        audit: Arc<dyn AuditSink>,
        webhook: Option<Arc<WebhookClient>>,
    ) -> Self {
        let state = FirewallState::new(&config);
        Self {
            config,
            audit,
            webhook,
            state: Mutex::new(state),
        }
    }

    fn is_webhook_eligible(&self, reason: TaintDenyReason) -> bool {
        if self.webhook.is_none() {
            return false;
        }
        match reason {
            TaintDenyReason::TaintedCrossOriginWrite
            | TaintDenyReason::TaintedSameOriginUgcWrite => {
                self.config.taint.on_tainted_cross_origin_write == TaintAction::Webhook
            }
            TaintDenyReason::TaintedSensitiveNav => {
                self.config.taint.on_tainted_sensitive_nav == TaintAction::Webhook
            }
            // Deterministic blocks NEVER delegate to external webhooks (INV-03).
            TaintDenyReason::CapacityExhausted
            | TaintDenyReason::TaintedOversizedQuery
            | TaintDenyReason::TaintedScriptEval => false,
        }
    }

    /// Enforces the deterministic `max_tainted_query_bytes` guard before any
    /// webhook escalation (F-001). Because `TaintKernel::step` evaluates
    /// `HttpVerb::Write` and `OriginTier::TrustedSensitive` before
    /// `query_bytes`, any oversized query on a tainted non-exempt request or
    /// navigation must fail closed deterministically with zero webhook calls.
    fn is_deterministic_oversized_query(&self, ev: &TaintEvent) -> bool {
        let cdn_oauth_read_exempt =
            ev.is_cdn_or_oauth_read && matches!(ev.verb, HttpVerb::Read | HttpVerb::Connect);
        matches!(
            ev.kind,
            TaintEventKind::Navigate | TaintEventKind::HttpRequest
        ) && !cdn_oauth_read_exempt
            && (ev.query_bytes as usize) > self.config.taint.max_tainted_query_bytes
    }

    fn snapshot_taint_flags(&self, state: &FirewallState, explicit_ctx_id: Option<u32>) -> u32 {
        if let Some(cid) = explicit_ctx_id {
            return state.kernel.context_taint_flags(cid);
        }
        let mut active_ids = [0u32; DEFAULT_MAX_CTX];
        let count = state.kernel.active_context_ids(&mut active_ids);
        let mut joined = 0u32;
        for &cid in &active_ids[..count] {
            joined |= state.kernel.context_taint_flags(cid);
        }
        joined
    }

    fn record_approved_taint_join(
        kernel: &mut TaintSession,
        explicit_ctx_id: Option<u32>,
        ev_template: TaintEvent,
    ) -> TaintDecision {
        if kernel.is_overflowed() {
            return TaintDecision::Deny(TaintDenyReason::CapacityExhausted);
        }
        if let Some(ctx_id) = explicit_ctx_id {
            let mut ev = ev_template;
            ev.ctx_id = ctx_id;
            return kernel.record_approved_event(ev);
        }
        let mut active_ids = [0u32; DEFAULT_MAX_CTX];
        let count = kernel.active_context_ids(&mut active_ids);
        if count == 0 {
            return kernel.record_approved_event(ev_template);
        }
        for &cid in &active_ids[..count] {
            let mut commit_ev = ev_template;
            commit_ev.ctx_id = cid;
            if let TaintDecision::Deny(reason) = kernel.record_approved_event(commit_ev) {
                return TaintDecision::Deny(reason);
            }
        }
        TaintDecision::Allow
    }

    fn finalize_after_webhook_allow(&self, esc: WebhookEscalation) -> HookDecision {
        let Ok(mut state) = self.state.lock() else {
            return HookDecision::Deny {
                reason: "firewall_lock_poisoned".to_owned(),
            };
        };
        if state.kernel.is_overflowed() {
            return HookDecision::Deny {
                reason: TaintDenyReason::CapacityExhausted.as_code().to_owned(),
            };
        }

        // Allocate a fresh tab_id for an approved Page.navigate on a brand-new
        // session so MAX_TABS enforcement applies uniformly (F-003).
        let mut approved_event = esc.approved_event;
        let allocated_nav_tab: Option<u32> = if let Some(ref nav) = esc.post_allow_nav {
            if let Some(existing) = state
                .cdp_sessions
                .get(&(nav.conn_id, nav.session_key.clone()))
            {
                if approved_event.tab_id == 0 {
                    approved_event.tab_id = existing.tab_id;
                }
                None
            } else {
                let new_tab = state.alloc_tab_id();
                if approved_event.tab_id == 0 {
                    approved_event.tab_id = new_tab;
                }
                Some(new_tab)
            }
        } else {
            None
        };

        if let TaintDecision::Deny(reason) =
            Self::record_approved_taint_join(&mut state.kernel, esc.explicit_ctx_id, approved_event)
        {
            return HookDecision::Deny {
                reason: reason.as_code().to_owned(),
            };
        }

        if let Some(nav) = esc.post_allow_nav {
            if let Some(entry) = state
                .cdp_sessions
                .get_mut(&(nav.conn_id, nav.session_key.clone()))
            {
                entry.current_url = Some(nav.url.clone());
            } else {
                let new_tab = allocated_nav_tab.unwrap_or_else(|| state.alloc_tab_id());
                state.cdp_sessions.insert(
                    (nav.conn_id, nav.session_key),
                    CdpSessionMeta {
                        ctx_id: nav.resolved_ctx_id,
                        tab_id: new_tab,
                        current_url: Some(nav.url.clone()),
                    },
                );
            }
            let sync_tid = nav.effective_tid.or_else(|| {
                if !nav.sid.is_empty() {
                    state
                        .session_to_target
                        .get(&(nav.conn_id, nav.sid.clone()))
                        .cloned()
                } else {
                    None
                }
            });
            sync_target_and_session_urls(
                &mut state,
                nav.conn_id,
                &nav.sid,
                sync_tid.as_deref(),
                &nav.url,
            );
        }
        HookDecision::Allow
    }

    /// Returns `true` if any active browser context is currently tainted.
    #[must_use]
    pub fn is_any_context_tainted(&self) -> bool {
        match self.state.lock() {
            Ok(g) => g.kernel.is_any_context_tainted(),
            Err(_) => true, // Fail closed on poisoned mutex.
        }
    }

    /// Returns `true` if fixed taint capacity has permanently latched overflow.
    #[must_use]
    pub fn is_overflowed(&self) -> bool {
        match self.state.lock() {
            Ok(g) => g.kernel.is_overflowed(),
            Err(_) => true,
        }
    }

    /// Returns the `taint_flags` bitmask for the named browser context (or `0`).
    #[must_use]
    pub fn context_taint_flags(&self, ctx_label: &str) -> u32 {
        match self.state.lock() {
            Ok(g) => g
                .ctx_intern
                .get(ctx_label)
                .map(|&id| g.kernel.context_taint_flags(id))
                .unwrap_or(0),
            Err(_) => TAINT_FLAG_READ_UNTRUSTED,
        }
    }

    /// Registers an additional session-minted canary secret (`>= 8` bytes).
    pub fn register_canary(&self, secret: &str, source_origin: Option<u64>) -> bool {
        match self.state.lock() {
            Ok(mut g) => g.canary.register_secret(secret, source_origin),
            Err(_) => false,
        }
    }

    /// Number of currently tracked canary secrets.
    #[must_use]
    pub fn canary_count(&self) -> usize {
        match self.state.lock() {
            Ok(g) => g.canary.len(),
            Err(_) => 0,
        }
    }

    fn emit_canary_audit(
        &self,
        component: AuditComponent,
        reason: &str,
        m: CanaryMatch,
        host: &str,
    ) {
        // Never log the secret value itself; log only redacted encoding + slot metadata.
        self.audit.record(
            AuditEvent::new(
                component,
                AuditAction::Block,
                format!("{reason}_{}", m.encoding.as_str()),
            )
            .with_host(host),
        );
    }

    fn evaluate_taint_join(
        &self,
        state: &mut FirewallState,
        explicit_ctx_id: Option<u32>,
        ev_template: TaintEvent,
    ) -> TaintDecision {
        if state.kernel.is_overflowed() {
            return TaintDecision::Deny(TaintDenyReason::CapacityExhausted);
        }

        if let Some(ctx_id) = explicit_ctx_id {
            let mut ev = ev_template;
            ev.ctx_id = ctx_id;
            return state.kernel.step(ev);
        }

        let mut active_ids = [0u32; DEFAULT_MAX_CTX];
        let count = state.kernel.active_context_ids(&mut active_ids);
        if count == 0 {
            return state.kernel.step(ev_template);
        }

        // Conservative join (DD-04 / F-002 / F-003 / SEC-03):
        // 1. Probe EVERY active context against a fresh snapshot of state.kernel so
        //    probes never cross-contaminate and an earlier webhook-eligible denial
        //    can never mask a later context's CapacityExhausted or stricter denial.
        let mut strictest_denial: Option<TaintDenyReason> = None;
        for &cid in &active_ids[..count] {
            let mut snapshot = state.kernel;
            let mut probe = ev_template;
            probe.ctx_id = cid;
            if let TaintDecision::Deny(reason) = snapshot.step(probe) {
                if reason == TaintDenyReason::CapacityExhausted {
                    let _ = state.kernel.step(probe);
                    return TaintDecision::Deny(TaintDenyReason::CapacityExhausted);
                }
                strictest_denial = Some(match strictest_denial {
                    Some(prev) if deny_reason_priority(prev) >= deny_reason_priority(reason) => {
                        prev
                    }
                    _ => reason,
                });
            }
        }
        if let Some(reason) = strictest_denial {
            return TaintDecision::Deny(reason);
        }

        // 2. Commit transition across every active context so untagged traffic
        //    taints all active contexts conservatively without creating a phantom
        //    extra ctx_id = 0 slot that could overflow DEFAULT_MAX_CTX (F-003).
        for &cid in &active_ids[..count] {
            let mut commit_ev = ev_template;
            commit_ev.ctx_id = cid;
            if let TaintDecision::Deny(reason) = state.kernel.step(commit_ev) {
                return TaintDecision::Deny(reason);
            }
        }
        TaintDecision::Allow
    }

    fn evaluate_egress_request_sync(
        &self,
        ctx: &EgressRequestContext,
        allow_webhook: bool,
    ) -> SyncEvalOutcome {
        let Ok(mut state) = self.state.lock() else {
            return SyncEvalOutcome::Final(HookDecision::Deny {
                reason: "firewall_lock_poisoned".to_owned(),
            });
        };

        let target_origin = fingerprint_origin(&ctx.url.scheme, &ctx.url.host, ctx.url.port);

        // 1. Multi-encoding Canary & Secret Leak scan BEFORE upstream TCP dial (INV-06).
        //    Canary blocks are strictly deterministic and NEVER delegated to webhooks (INV-03).
        let full_url = format!(
            "{}://{}{}",
            ctx.url.scheme,
            ctx.url.host_header_value(),
            ctx.url.path_and_query
        );
        let body_lossy = String::from_utf8_lossy(&ctx.body);
        // Decode every non-hop header lossily from raw bytes so valid HTTP/1.1
        // obs-text (0x80..=0xFF) bytes can never skip CanaryScanner (F-004 / SEC-01).
        let header_strings: Vec<String> = ctx
            .headers
            .iter()
            .filter(|(k, _)| !is_proxy_hop_header(k.as_str()))
            .map(|(k, v)| format!("{}: {}", k.as_str(), String::from_utf8_lossy(v.as_bytes())))
            .collect();
        let mut payloads: Vec<&str> = Vec::with_capacity(2 + header_strings.len());
        payloads.push(full_url.as_str());
        if !body_lossy.is_empty() {
            payloads.push(body_lossy.as_ref());
        }
        for hs in &header_strings {
            payloads.push(hs.as_str());
        }
        if let Some(canary_match) = state.canary.scan_egress(target_origin, &payloads) {
            self.emit_canary_audit(
                AuditComponent::Egress,
                "canary_leak_egress",
                canary_match,
                &ctx.url.host,
            );
            return SyncEvalOutcome::Final(HookDecision::Deny {
                reason: "canary_leak_egress".to_owned(),
            });
        }

        // 2. Cross-tab taint evaluation (BS-008).
        let (path_only, query_bytes) = split_path_and_query_len(&ctx.url.path_and_query);
        let (tier, is_ugc_path) =
            self.config
                .classify_origin(&ctx.url.scheme, &ctx.url.host, ctx.url.port, path_only);
        let verb = classify_http_verb(&ctx.method);
        // Scope non-CONNECT HTTP GET exemptions strictly to non-sensitive OAuth IdPs
        // and short-query dedicated first-party asset CDNs — never exempting multi-tenant
        // user-content hosts (*.cloudfront.net, cdn.jsdelivr.net, unpkg.com) or oversized
        // queries (F-007, SEC-12).
        let is_oauth = tier != OriginTier::TrustedSensitive
            && !is_ugc_path
            && self
                .config
                .is_oauth_idp_exempt(&ctx.url.scheme, &ctx.url.host, ctx.url.port);
        let is_first_party_cdn = tier != OriginTier::TrustedSensitive
            && !is_ugc_path
            && (query_bytes as usize) <= self.config.taint.max_tainted_query_bytes
            && self
                .config
                .is_first_party_asset_cdn(&ctx.url.scheme, &ctx.url.host, ctx.url.port);
        let is_cdn_or_oauth_read = verb == HttpVerb::Read && (is_oauth || is_first_party_cdn);
        let is_allowlisted_sensitive = !self.config.origins.allowed_origins.is_empty()
            && self
                .config
                .is_origin_allowed(&ctx.url.scheme, &ctx.url.host, ctx.url.port);

        let ev = TaintEvent {
            ctx_id: 0,
            tab_id: 0,
            origin_id: target_origin,
            tier,
            kind: TaintEventKind::HttpRequest,
            verb,
            query_bytes,
            is_ugc_path,
            is_cdn_or_oauth_read,
            is_allowlisted_sensitive,
        };

        let explicit_ctx = extract_proxy_auth_context(&ctx.headers);
        let explicit_id = explicit_ctx.as_deref().map(|label| state.intern_ctx(label));
        match self.evaluate_taint_join(&mut state, explicit_id, ev) {
            TaintDecision::Allow => SyncEvalOutcome::Final(HookDecision::Allow),
            TaintDecision::Deny(reason) => {
                if self.is_webhook_eligible(reason) && self.is_deterministic_oversized_query(&ev) {
                    return SyncEvalOutcome::Final(HookDecision::Deny {
                        reason: TaintDenyReason::TaintedOversizedQuery.as_code().to_owned(),
                    });
                }
                if allow_webhook && self.is_webhook_eligible(reason) {
                    if let Some(ref webhook) = self.webhook {
                        let taint_flags = self.snapshot_taint_flags(&state, explicit_id);
                        let request = WebhookRequest::from_redacted(
                            AuditComponent::Egress,
                            reason.as_code(),
                            &ctx.method,
                            &ctx.url.scheme,
                            &ctx.url.host,
                            ctx.url.port,
                            tier,
                            taint_flags,
                            is_ugc_path,
                        );
                        return SyncEvalOutcome::EscalateToWebhook(Box::new(WebhookEscalation {
                            webhook: Arc::clone(webhook),
                            request,
                            approved_event: ev,
                            explicit_ctx_id: explicit_id,
                            post_allow_nav: None,
                        }));
                    }
                }
                SyncEvalOutcome::Final(HookDecision::Deny {
                    reason: reason.as_code().to_owned(),
                })
            }
        }
    }

    fn evaluate_egress_connect_sync(
        &self,
        ctx: &EgressConnectContext,
        allow_webhook: bool,
    ) -> SyncEvalOutcome {
        let Ok(mut state) = self.state.lock() else {
            return SyncEvalOutcome::Final(HookDecision::Deny {
                reason: "firewall_lock_poisoned".to_owned(),
            });
        };

        let target_origin = fingerprint_origin("https", &ctx.authority.host, ctx.authority.port);
        let (tier, is_ugc_path) =
            self.config
                .classify_origin("https", &ctx.authority.host, ctx.authority.port, "/");
        let is_cdn_or_oauth_read = tier != OriginTier::TrustedSensitive
            && !is_ugc_path
            && self.config.is_cdn_or_oauth_read_exempt(
                "https",
                &ctx.authority.host,
                ctx.authority.port,
            );
        let is_allowlisted_sensitive = !self.config.origins.allowed_origins.is_empty()
            && self
                .config
                .is_origin_allowed("https", &ctx.authority.host, ctx.authority.port);

        let ev = TaintEvent {
            ctx_id: 0,
            tab_id: 0,
            origin_id: target_origin,
            tier,
            kind: TaintEventKind::HttpRequest,
            verb: HttpVerb::Connect,
            query_bytes: 0,
            is_ugc_path,
            is_cdn_or_oauth_read,
            is_allowlisted_sensitive,
        };
        let explicit_ctx = extract_proxy_auth_context(&ctx.headers);
        let explicit_id = explicit_ctx.as_deref().map(|label| state.intern_ctx(label));
        match self.evaluate_taint_join(&mut state, explicit_id, ev) {
            TaintDecision::Allow => SyncEvalOutcome::Final(HookDecision::Allow),
            TaintDecision::Deny(reason) => {
                if allow_webhook && self.is_webhook_eligible(reason) {
                    if let Some(ref webhook) = self.webhook {
                        let taint_flags = self.snapshot_taint_flags(&state, explicit_id);
                        let request = WebhookRequest::from_redacted(
                            AuditComponent::Egress,
                            reason.as_code(),
                            "CONNECT",
                            "https",
                            &ctx.authority.host,
                            ctx.authority.port,
                            tier,
                            taint_flags,
                            is_ugc_path,
                        );
                        return SyncEvalOutcome::EscalateToWebhook(Box::new(WebhookEscalation {
                            webhook: Arc::clone(webhook),
                            request,
                            approved_event: ev,
                            explicit_ctx_id: explicit_id,
                            post_allow_nav: None,
                        }));
                    }
                }
                SyncEvalOutcome::Final(HookDecision::Deny {
                    reason: reason.as_code().to_owned(),
                })
            }
        }
    }
}

impl EgressHook for SessionFirewall {
    fn on_request(&self, ctx: &EgressRequestContext) -> HookDecision {
        match self.evaluate_egress_request_sync(ctx, false) {
            SyncEvalOutcome::Final(d) => d,
            SyncEvalOutcome::EscalateToWebhook(_) => HookDecision::Deny {
                reason: "webhook_unavailable_in_sync_hook".to_owned(),
            },
        }
    }

    fn on_request_async<'a>(
        &'a self,
        ctx: &'a EgressRequestContext,
    ) -> Pin<Box<dyn Future<Output = HookDecision> + Send + 'a>> {
        // Acquire and DROP Mutex<FirewallState> synchronously before constructing
        // the async block so the lock can never be held across .await (INV-03).
        let outcome = self.evaluate_egress_request_sync(ctx, true);
        Box::pin(async move {
            match outcome {
                SyncEvalOutcome::Final(decision) => decision,
                SyncEvalOutcome::EscalateToWebhook(esc) => {
                    match esc.webhook.evaluate(&esc.request).await {
                        WebhookOutcome::Allow => self.finalize_after_webhook_allow(*esc),
                        WebhookOutcome::Deny { reason } => HookDecision::Deny { reason },
                    }
                }
            }
        })
    }

    fn on_redirect(&self, ctx: &EgressRedirectContext) -> HookDecision {
        let Ok(state) = self.state.lock() else {
            return HookDecision::Deny {
                reason: "firewall_lock_poisoned".to_owned(),
            };
        };

        if state.kernel.is_overflowed() {
            return HookDecision::Deny {
                reason: TaintDenyReason::CapacityExhausted.as_code().to_owned(),
            };
        }

        let target_origin = fingerprint_origin(
            &ctx.target_url.scheme,
            &ctx.target_url.host,
            ctx.target_url.port,
        );
        let resolved_full = format!(
            "{}://{}{}",
            ctx.target_url.scheme,
            ctx.target_url.host_header_value(),
            ctx.target_url.path_and_query
        );
        if let Some(m) = state.canary.scan_egress(
            target_origin,
            &[ctx.raw_target.as_str(), resolved_full.as_str()],
        ) {
            self.emit_canary_audit(
                AuditComponent::Egress,
                "canary_leak_redirect",
                m,
                &ctx.target_url.host,
            );
            return HookDecision::Deny {
                reason: "canary_leak_redirect".to_owned(),
            };
        }

        // Block tainted redirects with oversized query strings (unless pair-scoped
        // OAuth redirect or non-TrustedSensitive, non-UGC OAuth IdP target — never
        // bypassing oversized-query checks for static CDNs; F-007, SEC-12).
        let (target_path, query_bytes) = split_path_and_query_len(&ctx.target_url.path_and_query);
        let (target_tier, target_is_ugc) = self.config.classify_origin(
            &ctx.target_url.scheme,
            &ctx.target_url.host,
            ctx.target_url.port,
            target_path,
        );
        let is_oauth = self
            .config
            .is_oauth_redirect_pair(&ctx.source_url.host, &ctx.target_url.host)
            || (target_tier != OriginTier::TrustedSensitive
                && !target_is_ugc
                && self.config.is_oauth_idp_exempt(
                    &ctx.target_url.scheme,
                    &ctx.target_url.host,
                    ctx.target_url.port,
                ));
        if state.kernel.is_any_context_tainted()
            && !is_oauth
            && (query_bytes as usize) > self.config.taint.max_tainted_query_bytes
        {
            return HookDecision::Deny {
                reason: TaintDenyReason::TaintedOversizedQuery.as_code().to_owned(),
            };
        }

        HookDecision::Allow
    }

    fn on_connect(&self, ctx: &EgressConnectContext) -> HookDecision {
        match self.evaluate_egress_connect_sync(ctx, false) {
            SyncEvalOutcome::Final(d) => d,
            SyncEvalOutcome::EscalateToWebhook(_) => HookDecision::Deny {
                reason: "webhook_unavailable_in_sync_hook".to_owned(),
            },
        }
    }

    fn on_connect_async<'a>(
        &'a self,
        ctx: &'a EgressConnectContext,
    ) -> Pin<Box<dyn Future<Output = HookDecision> + Send + 'a>> {
        let outcome = self.evaluate_egress_connect_sync(ctx, true);
        Box::pin(async move {
            match outcome {
                SyncEvalOutcome::Final(decision) => decision,
                SyncEvalOutcome::EscalateToWebhook(esc) => {
                    match esc.webhook.evaluate(&esc.request).await {
                        WebhookOutcome::Allow => self.finalize_after_webhook_allow(*esc),
                        WebhookOutcome::Deny { reason } => HookDecision::Deny { reason },
                    }
                }
            }
        })
    }

    fn on_response(&self, ctx: &EgressResponseContext) -> HookDecision {
        let Ok(mut state) = self.state.lock() else {
            return HookDecision::Deny {
                reason: "firewall_lock_poisoned".to_owned(),
            };
        };

        let (path_only, _) = split_path_and_query_len(&ctx.url.path_and_query);
        let (tier, _) =
            self.config
                .classify_origin(&ctx.url.scheme, &ctx.url.host, ctx.url.port, path_only);
        if tier == OriginTier::TrustedSensitive {
            let source_origin = fingerprint_origin(&ctx.url.scheme, &ctx.url.host, ctx.url.port);
            let _ = state.canary.observe_sensitive_response(
                source_origin,
                &ctx.headers,
                &ctx.body_prefix,
            );
        }

        HookDecision::Allow
    }
}

impl SessionFirewall {
    fn evaluate_cdp_command_sync(
        &self,
        conn_id: u64,
        ctx: &CdpCommandContext,
        allow_webhook: bool,
    ) -> SyncEvalOutcome {
        let Ok(mut state) = self.state.lock() else {
            return SyncEvalOutcome::Final(HookDecision::Deny {
                reason: "firewall_lock_poisoned".to_owned(),
            });
        };

        if state.kernel.is_overflowed() {
            return SyncEvalOutcome::Final(HookDecision::Deny {
                reason: TaintDenyReason::CapacityExhausted.as_code().to_owned(),
            });
        }

        let sid = ctx.session_id.as_deref().unwrap_or("");
        let effective_tid: Option<String> = ctx
            .target_id
            .as_deref()
            .filter(|t| !t.is_empty())
            .map(str::to_owned)
            .or_else(|| {
                if sid.is_empty() {
                    state.conn_page_target.get(&conn_id).cloned()
                } else {
                    None
                }
            });
        let session_key = cdp_session_key(sid, effective_tid.as_deref());
        let (resolved_ctx_id, tab_id, current_url) =
            state.resolve_cdp_command_context(conn_id, ctx);

        // Passively record pending AXTree / DOMSnapshot requests for upstream frame
        // correlation strictly per `session_key` (`sid` or `target:{tid}`, DD-02, F-005, SEC-06),
        // failing closed on capacity saturation instead of silently disabling sanitization.
        if let Some(ref id_val) = ctx.id {
            let id_key = cdp_id_key(id_val);
            match ctx.method.as_str() {
                "Accessibility.getFullAXTree" => {
                    let key = (conn_id, session_key.clone(), id_key);
                    if !state.pending_cdp.contains_key(&key)
                        && state.pending_cdp.len() >= MAX_PENDING_CDP_REQUESTS
                    {
                        return SyncEvalOutcome::Final(HookDecision::Deny {
                            reason: "cdp_pending_capacity_exhausted".to_owned(),
                        });
                    }
                    state.pending_cdp.insert(key, PendingCdpKind::GetFullAxTree);
                }
                "DOMSnapshot.captureSnapshot" => {
                    let key = (conn_id, session_key.clone(), id_key);
                    if !state.pending_cdp.contains_key(&key)
                        && state.pending_cdp.len() >= MAX_PENDING_CDP_REQUESTS
                    {
                        return SyncEvalOutcome::Final(HookDecision::Deny {
                            reason: "cdp_pending_capacity_exhausted".to_owned(),
                        });
                    }
                    let computed_styles: Vec<String> = ctx
                        .params
                        .as_ref()
                        .and_then(|p| p.get("computedStyles"))
                        .and_then(Value::as_array)
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|v| v.as_str().map(str::to_owned))
                                .collect()
                        })
                        .unwrap_or_default();
                    state
                        .pending_cdp
                        .insert(key, PendingCdpKind::CaptureDomSnapshot { computed_styles });
                }
                _ => {}
            }
        }

        // Gate script evaluation methods when the context (or conservative join) is tainted.
        // ScriptEval blocks are strictly deterministic and NEVER delegate to webhooks (INV-03).
        if matches!(
            ctx.method.as_str(),
            "Runtime.evaluate" | "Runtime.callFunctionOn" | "Page.addScriptToEvaluateOnNewDocument"
        ) {
            let (origin_id, tier, is_ugc) =
                classify_optional_url(&self.config, current_url.as_deref());
            let ev = TaintEvent {
                ctx_id: resolved_ctx_id.unwrap_or(0),
                tab_id,
                origin_id,
                tier,
                kind: TaintEventKind::ScriptEval,
                verb: HttpVerb::Other,
                query_bytes: 0,
                is_ugc_path: is_ugc,
                is_cdn_or_oauth_read: false,
                is_allowlisted_sensitive: false,
            };
            return SyncEvalOutcome::Final(
                match self.evaluate_taint_join(&mut state, resolved_ctx_id, ev) {
                    TaintDecision::Allow => HookDecision::Allow,
                    TaintDecision::Deny(reason) => HookDecision::Deny {
                        reason: reason.as_code().to_owned(),
                    },
                },
            );
        }

        // Gate Page.navigate and Target.createTarget fail-closed (SEC-02 + BS-008).
        if matches!(ctx.method.as_str(), "Page.navigate" | "Target.createTarget") {
            let raw_url_opt = ctx
                .params
                .as_ref()
                .and_then(|p| p.get("url"))
                .and_then(Value::as_str);

            let Some(url_str) = raw_url_opt else {
                if ctx.method == "Target.createTarget" {
                    return SyncEvalOutcome::Final(HookDecision::Allow);
                }
                return SyncEvalOutcome::Final(HookDecision::Deny {
                    reason: "invalid_url".to_owned(),
                });
            };

            let trimmed = url_str.trim();
            if trimmed.eq_ignore_ascii_case("about:blank")
                || (ctx.method == "Target.createTarget" && trimmed.is_empty())
            {
                return SyncEvalOutcome::Final(HookDecision::Allow);
            }

            match parse_http_url(trimmed) {
                Ok(parsed) => {
                    let (path_only, query_bytes) = split_path_and_query_len(&parsed.path_and_query);
                    let (tier, is_ugc_path) = self.config.classify_origin(
                        &parsed.scheme,
                        &parsed.host,
                        parsed.port,
                        path_only,
                    );
                    let origin_id = fingerprint_origin(&parsed.scheme, &parsed.host, parsed.port);
                    // Only non-sensitive OAuth IdPs are exempt on page navigation (never static CDNs; SEC-12).
                    let is_cdn_or_oauth_read = tier != OriginTier::TrustedSensitive
                        && !is_ugc_path
                        && self.config.is_oauth_idp_exempt(
                            &parsed.scheme,
                            &parsed.host,
                            parsed.port,
                        );
                    let is_allowlisted_sensitive = !self.config.origins.allowed_origins.is_empty()
                        && self
                            .config
                            .is_origin_allowed(&parsed.scheme, &parsed.host, parsed.port);
                    let ev = TaintEvent {
                        ctx_id: resolved_ctx_id.unwrap_or(0),
                        tab_id,
                        origin_id,
                        tier,
                        kind: TaintEventKind::Navigate,
                        verb: HttpVerb::Read,
                        query_bytes,
                        is_ugc_path,
                        is_cdn_or_oauth_read,
                        is_allowlisted_sensitive,
                    };
                    match self.evaluate_taint_join(&mut state, resolved_ctx_id, ev) {
                        TaintDecision::Allow => {
                            if ctx.method == "Page.navigate" {
                                if let Some(entry) =
                                    state.cdp_sessions.get_mut(&(conn_id, session_key.clone()))
                                {
                                    entry.current_url = Some(trimmed.to_owned());
                                } else {
                                    let new_tab = state.alloc_tab_id();
                                    state.cdp_sessions.insert(
                                        (conn_id, session_key),
                                        CdpSessionMeta {
                                            ctx_id: resolved_ctx_id,
                                            tab_id: new_tab,
                                            current_url: Some(trimmed.to_owned()),
                                        },
                                    );
                                }
                                let sync_tid = effective_tid.or_else(|| {
                                    if !sid.is_empty() {
                                        state
                                            .session_to_target
                                            .get(&(conn_id, sid.to_owned()))
                                            .cloned()
                                    } else {
                                        None
                                    }
                                });
                                sync_target_and_session_urls(
                                    &mut state,
                                    conn_id,
                                    sid,
                                    sync_tid.as_deref(),
                                    trimmed,
                                );
                            }
                            return SyncEvalOutcome::Final(HookDecision::Allow);
                        }
                        TaintDecision::Deny(reason) => {
                            if self.is_webhook_eligible(reason)
                                && self.is_deterministic_oversized_query(&ev)
                            {
                                return SyncEvalOutcome::Final(HookDecision::Deny {
                                    reason: TaintDenyReason::TaintedOversizedQuery
                                        .as_code()
                                        .to_owned(),
                                });
                            }
                            if allow_webhook && self.is_webhook_eligible(reason) {
                                if let Some(ref webhook) = self.webhook {
                                    let taint_flags =
                                        self.snapshot_taint_flags(&state, resolved_ctx_id);
                                    let request = WebhookRequest::from_redacted(
                                        AuditComponent::Cdp,
                                        reason.as_code(),
                                        &ctx.method,
                                        &parsed.scheme,
                                        &parsed.host,
                                        parsed.port,
                                        tier,
                                        taint_flags,
                                        is_ugc_path,
                                    );
                                    let post_allow_nav = if ctx.method == "Page.navigate" {
                                        Some(PostAllowNavUpdate {
                                            conn_id,
                                            sid: sid.to_owned(),
                                            session_key,
                                            effective_tid,
                                            resolved_ctx_id,
                                            url: trimmed.to_owned(),
                                        })
                                    } else {
                                        None
                                    };
                                    return SyncEvalOutcome::EscalateToWebhook(Box::new(
                                        WebhookEscalation {
                                            webhook: Arc::clone(webhook),
                                            request,
                                            approved_event: ev,
                                            explicit_ctx_id: resolved_ctx_id,
                                            post_allow_nav,
                                        },
                                    ));
                                }
                            }
                            return SyncEvalOutcome::Final(HookDecision::Deny {
                                reason: reason.as_code().to_owned(),
                            });
                        }
                    }
                }
                Err(crate::egress_proxy::EgressBlockReason::FileSchemeBlocked) => {
                    if self.config.ssrf.block_file_scheme {
                        return SyncEvalOutcome::Final(HookDecision::Deny {
                            reason: "file_scheme_blocked".to_owned(),
                        });
                    }
                    return SyncEvalOutcome::Final(HookDecision::Allow);
                }
                Err(crate::egress_proxy::EgressBlockReason::SchemeBlocked) => {
                    if is_script_or_data_scheme(trimmed) {
                        if self.config.cdp_gates.runtime_evaluate == CdpGateMode::Deny {
                            return SyncEvalOutcome::Final(HookDecision::Deny {
                                reason: "cdp_script_method_denied".to_owned(),
                            });
                        }
                        let (origin_id, tier, is_ugc) =
                            classify_optional_url(&self.config, current_url.as_deref());
                        let ev = TaintEvent {
                            ctx_id: resolved_ctx_id.unwrap_or(0),
                            tab_id,
                            origin_id,
                            tier,
                            kind: TaintEventKind::ScriptEval,
                            verb: HttpVerb::Other,
                            query_bytes: 0,
                            is_ugc_path: is_ugc,
                            is_cdn_or_oauth_read: false,
                            is_allowlisted_sensitive: false,
                        };
                        return SyncEvalOutcome::Final(
                            match self.evaluate_taint_join(&mut state, resolved_ctx_id, ev) {
                                TaintDecision::Allow => HookDecision::Audit {
                                    reason: "cdp_script_scheme_nav".to_owned(),
                                },
                                TaintDecision::Deny(reason) => HookDecision::Deny {
                                    reason: reason.as_code().to_owned(),
                                },
                            },
                        );
                    }
                    return SyncEvalOutcome::Final(HookDecision::Deny {
                        reason: "scheme_blocked".to_owned(),
                    });
                }
                Err(reason) => {
                    return SyncEvalOutcome::Final(HookDecision::Deny {
                        reason: reason.as_code().to_owned(),
                    });
                }
            }
        }

        // Record DOM/AXTree reads against the tab's current origin so UGC/untrusted reads taint
        // while respecting OAuth/CDN read exemptions (F-002).
        if matches!(
            ctx.method.as_str(),
            "Accessibility.getFullAXTree" | "DOMSnapshot.captureSnapshot" | "DOM.getDocument"
        ) {
            if let Some(ref url_str) = current_url {
                if let Ok(parsed) = parse_http_url(url_str) {
                    let (path_only, _) = split_path_and_query_len(&parsed.path_and_query);
                    let (tier, is_ugc_path) = self.config.classify_origin(
                        &parsed.scheme,
                        &parsed.host,
                        parsed.port,
                        path_only,
                    );
                    let origin_id = fingerprint_origin(&parsed.scheme, &parsed.host, parsed.port);
                    // Only non-sensitive OAuth IdPs are exempt on DOM/AXTree reads (never static CDNs; SEC-12).
                    let is_cdn_or_oauth_read = tier != OriginTier::TrustedSensitive
                        && !is_ugc_path
                        && self.config.is_oauth_idp_exempt(
                            &parsed.scheme,
                            &parsed.host,
                            parsed.port,
                        );
                    let ev = TaintEvent {
                        ctx_id: resolved_ctx_id.unwrap_or(0),
                        tab_id,
                        origin_id,
                        tier,
                        kind: TaintEventKind::ReadDomOrAxTree,
                        verb: HttpVerb::Read,
                        query_bytes: 0,
                        is_ugc_path,
                        is_cdn_or_oauth_read,
                        is_allowlisted_sensitive: true,
                    };
                    if let TaintDecision::Deny(reason) =
                        self.evaluate_taint_join(&mut state, resolved_ctx_id, ev)
                    {
                        return SyncEvalOutcome::Final(HookDecision::Deny {
                            reason: reason.as_code().to_owned(),
                        });
                    }
                }
            }
        }

        SyncEvalOutcome::Final(HookDecision::Allow)
    }
}

impl CdpHook for SessionFirewall {
    fn on_ws_connection_opened(&self, conn_id: u64, client_path: &str) {
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        if let Some(rest) = client_path.strip_prefix("/devtools/page/") {
            let tid = rest.split(['/', '?', '#']).next().unwrap_or("");
            if !tid.is_empty() {
                state.conn_page_target.insert(conn_id, tid.to_owned());
            }
        }
    }

    fn on_client_command_for_conn(&self, conn_id: u64, ctx: &CdpCommandContext) -> HookDecision {
        match self.evaluate_cdp_command_sync(conn_id, ctx, false) {
            SyncEvalOutcome::Final(d) => d,
            SyncEvalOutcome::EscalateToWebhook(_) => HookDecision::Deny {
                reason: "webhook_unavailable_in_sync_hook".to_owned(),
            },
        }
    }

    fn on_client_command_async<'a>(
        &'a self,
        conn_id: u64,
        ctx: &'a CdpCommandContext,
    ) -> Pin<Box<dyn Future<Output = HookDecision> + Send + 'a>> {
        // Acquire and DROP Mutex<FirewallState> synchronously before constructing
        // the async block so the lock can never be held across .await (INV-03).
        let outcome = self.evaluate_cdp_command_sync(conn_id, ctx, true);
        Box::pin(async move {
            match outcome {
                SyncEvalOutcome::Final(decision) => decision,
                SyncEvalOutcome::EscalateToWebhook(esc) => {
                    match esc.webhook.evaluate(&esc.request).await {
                        WebhookOutcome::Allow => self.finalize_after_webhook_allow(*esc),
                        WebhookOutcome::Deny { reason } => HookDecision::Deny { reason },
                    }
                }
            }
        })
    }

    fn on_upstream_frame(&self, conn_id: u64, raw_json: &str) -> Option<String> {
        let mut parsed: Value = serde_json::from_str(raw_json).ok()?;
        let Ok(mut state) = self.state.lock() else {
            return None;
        };
        if self.process_upstream_cdp_value(&mut state, conn_id, &mut parsed, "", None, 0) {
            Some(parsed.to_string())
        } else {
            None
        }
    }

    fn on_connection_closed(&self, conn_id: u64) {
        if let Ok(mut state) = self.state.lock() {
            state.cdp_sessions.retain(|(c, _), _| *c != conn_id);
            state.session_to_target.retain(|(c, _), _| *c != conn_id);
            state.pending_cdp.retain(|(c, _, _), _| *c != conn_id);
            state.cached_snapshots.retain(|(c, _), _| *c != conn_id);
            state.conn_page_target.remove(&conn_id);
        }
    }
}

impl SessionFirewall {
    /// Recursively processes an upstream Chromium CDP JSON frame, unwrapping
    /// `Target.receivedMessageFromTarget` envelopes up to `MAX_CDP_UPSTREAM_NESTING_DEPTH`
    /// so non-flattened replies undergo identical DOM/Unicode hygiene, AXTree
    /// canary observation, passive URL tainting, and `pending_cdp` cleanup (SEC-05).
    fn process_upstream_cdp_value(
        &self,
        state: &mut FirewallState,
        conn_id: u64,
        parsed: &mut Value,
        inherited_sid: &str,
        inherited_target_id: Option<&str>,
        depth: usize,
    ) -> bool {
        let Some(obj) = parsed.as_object() else {
            return false;
        };
        let own_sid = obj
            .get("sessionId")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty());
        let sid = own_sid.unwrap_or(inherited_sid).to_owned();

        // 1. Track upstream CDP lifecycle events passively (zero synthetic RPCs).
        if let Some(method) = obj.get("method").and_then(Value::as_str).map(str::to_owned) {
            match method.as_str() {
                "Target.receivedMessageFromTarget" => {
                    if depth >= MAX_CDP_UPSTREAM_NESTING_DEPTH {
                        return false;
                    }
                    let (inner_raw, nested_sid, nested_target_id) = {
                        let Some(params) = obj.get("params").and_then(Value::as_object) else {
                            return false;
                        };
                        let Some(msg) = params.get("message").and_then(Value::as_str) else {
                            return false;
                        };
                        let explicit_n_sid = params
                            .get("sessionId")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty());
                        let n_tid = params
                            .get("targetId")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned)
                            .or_else(|| inherited_target_id.map(str::to_owned));
                        // Do NOT inherit outer `&sid` when `params.sessionId` is omitted and
                        // `params.targetId` is present (matches cdp_proxy.rs:1206-1209; SEC-08).
                        let n_sid = match explicit_n_sid {
                            Some(s) => s.to_owned(),
                            None if n_tid.is_some() => String::new(),
                            None => sid.clone(),
                        };
                        (msg.to_owned(), n_sid, n_tid)
                    };
                    let Ok(mut inner_val) = serde_json::from_str::<Value>(&inner_raw) else {
                        return false;
                    };
                    let modified = self.process_upstream_cdp_value(
                        state,
                        conn_id,
                        &mut inner_val,
                        &nested_sid,
                        nested_target_id.as_deref(),
                        depth + 1,
                    );
                    if modified {
                        if let Some(params_mut) =
                            parsed.get_mut("params").and_then(Value::as_object_mut)
                        {
                            params_mut
                                .insert("message".to_owned(), Value::String(inner_val.to_string()));
                        }
                        return true;
                    }
                    return false;
                }
                "Target.attachedToTarget" => {
                    if let Some(params) = obj.get("params").and_then(Value::as_object) {
                        let attached_sid = params
                            .get("sessionId")
                            .and_then(Value::as_str)
                            .unwrap_or(&sid);
                        let target_info = params.get("targetInfo").and_then(Value::as_object);
                        let target_id = target_info
                            .and_then(|ti| ti.get("targetId"))
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty());
                        let opener_id = target_info
                            .and_then(|ti| ti.get("openerId"))
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty());
                        let raw_ctx_label = target_info
                            .and_then(|ti| ti.get("browserContextId"))
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty());
                        let url = target_info
                            .and_then(|ti| ti.get("url"))
                            .and_then(Value::as_str)
                            .map(str::to_owned);

                        // Inherit context from explicit browserContextId, existing targetId,
                        // openerId, or parent sessionId rather than silently dropping to 0 (SEC-03).
                        let ctx_id: Option<u32> = if let Some(label) = raw_ctx_label {
                            let cid = state.intern_ctx(label);
                            let _ = state.kernel.register_context(cid);
                            Some(cid)
                        } else if let Some(cid) =
                            target_id.and_then(|tid| state.target_to_ctx.get(tid).copied())
                        {
                            Some(cid)
                        } else if let Some(cid) =
                            opener_id.and_then(|oid| state.target_to_ctx.get(oid).copied())
                        {
                            Some(cid)
                        } else if !sid.is_empty() {
                            state
                                .cdp_sessions
                                .get(&(conn_id, sid.clone()))
                                .and_then(|m| m.ctx_id)
                        } else {
                            None
                        };

                        if let (Some(tid), Some(cid)) = (target_id, ctx_id) {
                            state.target_to_ctx.insert(tid.to_owned(), cid);
                        }
                        if !attached_sid.is_empty() {
                            if let Some(tid) = target_id {
                                state
                                    .session_to_target
                                    .insert((conn_id, attached_sid.to_owned()), tid.to_owned());
                            }
                        }
                        let tab_id = state.alloc_tab_id();
                        let meta = CdpSessionMeta {
                            ctx_id,
                            tab_id,
                            current_url: url.clone(),
                        };
                        state
                            .cdp_sessions
                            .insert((conn_id, attached_sid.to_owned()), meta.clone());
                        if let Some(ref u) = url {
                            self.record_passive_url_observation(state, &meta, u);
                        }
                    }
                }
                "Target.detachedFromTarget" => {
                    // Reclaim per-session and per-target correlation state on detach
                    // so pending_cdp and session_to_target cannot leak even when modern
                    // Chromium omits deprecated `params.targetId` (F-005, SEC-06, SEC-09).
                    if let Some(params) = obj.get("params").and_then(Value::as_object) {
                        let mut mapped_tid: Option<String> = None;
                        if let Some(detached_sid) = params.get("sessionId").and_then(Value::as_str)
                        {
                            mapped_tid = state
                                .session_to_target
                                .remove(&(conn_id, detached_sid.to_owned()));
                            state
                                .cdp_sessions
                                .remove(&(conn_id, detached_sid.to_owned()));
                            state
                                .cached_snapshots
                                .remove(&(conn_id, detached_sid.to_owned()));
                            state
                                .pending_cdp
                                .retain(|(c, s, _), _| !(*c == conn_id && s == detached_sid));
                        }
                        let explicit_tid = params
                            .get("targetId")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned);
                        // Apply the remaining-session check uniformly to BOTH explicit and
                        // mapped targetIds so detaching one session on a multi-session target
                        // never purges in-flight state for sibling sessions (SEC-09, SEC-10).
                        let candidate_tid = explicit_tid.or(mapped_tid);
                        let effective_tid = candidate_tid.filter(|tid| {
                            !state
                                .session_to_target
                                .iter()
                                .any(|((c, _), t)| *c == conn_id && t == tid)
                        });
                        if let Some(detached_tid) = effective_tid {
                            let target_key = format!("target:{detached_tid}");
                            state.cdp_sessions.remove(&(conn_id, target_key.clone()));
                            state
                                .cached_snapshots
                                .remove(&(conn_id, target_key.clone()));
                            state
                                .pending_cdp
                                .retain(|(c, s, _), _| !(*c == conn_id && s == &target_key));
                        }
                    }
                }
                "Target.targetInfoChanged" => {
                    if let Some(ti) = obj
                        .get("params")
                        .and_then(|p| p.get("targetInfo"))
                        .and_then(Value::as_object)
                    {
                        let target_id = ti
                            .get("targetId")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty());
                        let opener_id = ti
                            .get("openerId")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty());
                        let raw_ctx_label = ti
                            .get("browserContextId")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty());

                        // Verify that the wrapping flattened `sid` actually belongs to
                        // `targetInfo.targetId` so Target.setDiscoverTargets events for a
                        // sibling target never overwrite `sid`'s ctx_id/URL or leak `sid`'s
                        // ctx_id onto an unrelated target (SEC-11).
                        let sid_belongs_to_target = !sid.is_empty()
                            && match (
                                target_id,
                                state.session_to_target.get(&(conn_id, sid.clone())),
                            ) {
                                (Some(tid), Some(mapped)) => mapped == tid,
                                (Some(_), None) => false,
                                (None, _) => true,
                            };

                        // Resolve browserContextId directly from targetInfo (F-003 / SEC-03 / SEC-11).
                        let ctx_id: Option<u32> = if let Some(label) = raw_ctx_label {
                            let cid = state.intern_ctx(label);
                            let _ = state.kernel.register_context(cid);
                            Some(cid)
                        } else if let Some(cid) =
                            target_id.and_then(|tid| state.target_to_ctx.get(tid).copied())
                        {
                            Some(cid)
                        } else if let Some(cid) =
                            opener_id.and_then(|oid| state.target_to_ctx.get(oid).copied())
                        {
                            Some(cid)
                        } else if sid_belongs_to_target {
                            state
                                .cdp_sessions
                                .get(&(conn_id, sid.clone()))
                                .and_then(|m| m.ctx_id)
                        } else {
                            None
                        };

                        if let (Some(tid), Some(cid)) = (target_id, ctx_id) {
                            state.target_to_ctx.insert(tid.to_owned(), cid);
                        }

                        if let Some(url) = ti.get("url").and_then(Value::as_str) {
                            let tab_id = if sid_belongs_to_target {
                                if let Some(entry) =
                                    state.cdp_sessions.get_mut(&(conn_id, sid.clone()))
                                {
                                    if ctx_id.is_some() {
                                        entry.ctx_id = ctx_id;
                                    }
                                    entry.current_url = Some(url.to_owned());
                                    entry.tab_id
                                } else {
                                    let tid = state.alloc_tab_id();
                                    state.cdp_sessions.insert(
                                        (conn_id, sid.clone()),
                                        CdpSessionMeta {
                                            ctx_id,
                                            tab_id: tid,
                                            current_url: Some(url.to_owned()),
                                        },
                                    );
                                    tid
                                }
                            } else {
                                0
                            };
                            let meta = CdpSessionMeta {
                                ctx_id,
                                tab_id,
                                current_url: Some(url.to_owned()),
                            };
                            let sync_sid = if sid_belongs_to_target {
                                sid.as_str()
                            } else {
                                ""
                            };
                            sync_target_and_session_urls(state, conn_id, sync_sid, target_id, url);
                            self.record_passive_url_observation(state, &meta, url);
                        }
                    }
                }
                "Page.frameNavigated" => {
                    if let Some(url) = obj
                        .get("params")
                        .and_then(|p| p.get("frame"))
                        .and_then(|f| f.get("url"))
                        .and_then(Value::as_str)
                    {
                        let effective_tid: Option<String> = inherited_target_id
                            .filter(|t| !t.is_empty())
                            .map(str::to_owned)
                            .or_else(|| {
                                if !sid.is_empty() {
                                    state
                                        .session_to_target
                                        .get(&(conn_id, sid.clone()))
                                        .cloned()
                                } else {
                                    state.conn_page_target.get(&conn_id).cloned()
                                }
                            });
                        let session_key = cdp_session_key(&sid, effective_tid.as_deref());
                        let resolved_target_ctx = effective_tid
                            .as_deref()
                            .and_then(|tid| state.target_to_ctx.get(tid).copied());
                        let meta = if let Some(entry) =
                            state.cdp_sessions.get_mut(&(conn_id, session_key.clone()))
                        {
                            if let Some(tcid) = resolved_target_ctx {
                                entry.ctx_id = Some(tcid);
                            }
                            entry.current_url = Some(url.to_owned());
                            entry.clone()
                        } else {
                            let tab_id = state.alloc_tab_id();
                            let created = CdpSessionMeta {
                                ctx_id: resolved_target_ctx,
                                tab_id,
                                current_url: Some(url.to_owned()),
                            };
                            state
                                .cdp_sessions
                                .insert((conn_id, session_key), created.clone());
                            created
                        };
                        sync_target_and_session_urls(
                            state,
                            conn_id,
                            &sid,
                            effective_tid.as_deref(),
                            url,
                        );
                        self.record_passive_url_observation(state, &meta, url);
                    }
                }
                _ => {}
            }
            return false;
        }

        // 2. Correlate upstream replies to pending AXTree / DOMSnapshot requests strictly
        //    per sessionId or targetId (never falling back to `""` when sid/targetId is
        //    present, preventing cross-session hijack and URL bleed; DD-02, SEC-05, SEC-06).
        let Some(id_key) = obj.get("id").map(cdp_id_key) else {
            return false;
        };
        let resolved_target_id: Option<String> = inherited_target_id
            .filter(|t| !t.is_empty())
            .map(str::to_owned)
            .or_else(|| {
                if !sid.is_empty() {
                    state
                        .session_to_target
                        .get(&(conn_id, sid.clone()))
                        .cloned()
                } else {
                    state.conn_page_target.get(&conn_id).cloned()
                }
            });

        let mut matched_key = String::new();
        let mut pending: Option<PendingCdpKind> = None;
        if !sid.is_empty() {
            if let Some(p) = state
                .pending_cdp
                .remove(&(conn_id, sid.clone(), id_key.clone()))
            {
                matched_key = sid.clone();
                pending = Some(p);
            }
        }
        if pending.is_none() {
            if let Some(ref tid) = resolved_target_id {
                let target_key = format!("target:{tid}");
                if let Some(p) =
                    state
                        .pending_cdp
                        .remove(&(conn_id, target_key.clone(), id_key.clone()))
                {
                    matched_key = target_key;
                    pending = Some(p);
                }
            }
        }
        if pending.is_none() && sid.is_empty() && resolved_target_id.is_none() {
            if let Some(p) = state.pending_cdp.remove(&(conn_id, String::new(), id_key)) {
                pending = Some(p);
            }
        }
        let Some(pending) = pending else {
            return false;
        };

        let snapshot_key = if !matched_key.is_empty() {
            matched_key
        } else {
            cdp_session_key(&sid, resolved_target_id.as_deref())
        };

        match pending {
            PendingCdpKind::CaptureDomSnapshot { computed_styles } => {
                let (snap, report) =
                    audit_or_strip_dom_snapshot(parsed, &computed_styles, &self.config.dom_hygiene);
                if state.cached_snapshots.len() >= MAX_CACHED_DOM_SNAPSHOTS {
                    state.cached_snapshots.clear();
                }
                state.cached_snapshots.insert((conn_id, snapshot_key), snap);
                self.record_dom_hygiene_report(&sid, &report);
                report.modified()
            }
            PendingCdpKind::GetFullAxTree => {
                // Passively observe sensitive tokens strictly from THIS session/target's URL
                // (never falling back to `""` when sid or targetId is known; SEC-06).
                let session_url = if !sid.is_empty() {
                    state
                        .cdp_sessions
                        .get(&(conn_id, sid.clone()))
                        .and_then(|m| m.current_url.clone())
                        .or_else(|| {
                            resolved_target_id.as_deref().and_then(|tid| {
                                state
                                    .cdp_sessions
                                    .get(&(conn_id, format!("target:{tid}")))
                                    .and_then(|m| m.current_url.clone())
                            })
                        })
                } else if let Some(ref tid) = resolved_target_id {
                    state
                        .cdp_sessions
                        .get(&(conn_id, format!("target:{tid}")))
                        .and_then(|m| m.current_url.clone())
                } else {
                    state
                        .cdp_sessions
                        .get(&(conn_id, String::new()))
                        .and_then(|m| m.current_url.clone())
                };
                if let Some(ref url_str) = session_url {
                    if let Ok(u) = parse_http_url(url_str) {
                        let (path_only, _) = split_path_and_query_len(&u.path_and_query);
                        let (tier, _) = self
                            .config
                            .classify_origin(&u.scheme, &u.host, u.port, path_only);
                        if tier == OriginTier::TrustedSensitive {
                            let src = fingerprint_origin(&u.scheme, &u.host, u.port);
                            observe_ax_tree_sensitive_tokens(&mut state.canary, src, parsed);
                        }
                    }
                }

                let cached = state
                    .cached_snapshots
                    .get(&(conn_id, snapshot_key))
                    .or_else(|| {
                        if !sid.is_empty() {
                            state.cached_snapshots.get(&(conn_id, sid.clone()))
                        } else {
                            None
                        }
                    })
                    .or_else(|| {
                        resolved_target_id.as_deref().and_then(|tid| {
                            state
                                .cached_snapshots
                                .get(&(conn_id, format!("target:{tid}")))
                        })
                    })
                    .or_else(|| {
                        if sid.is_empty() && resolved_target_id.is_none() {
                            state.cached_snapshots.get(&(conn_id, String::new()))
                        } else {
                            None
                        }
                    });
                let report = sanitize_ax_tree_json(parsed, cached, &self.config.dom_hygiene);
                self.record_dom_hygiene_report(&sid, &report);
                report.modified()
            }
        }
    }

    fn record_passive_url_observation(
        &self,
        state: &mut FirewallState,
        meta: &CdpSessionMeta,
        url: &str,
    ) {
        let Ok(parsed) = parse_http_url(url) else {
            return;
        };
        let (path_only, _) = split_path_and_query_len(&parsed.path_and_query);
        let (tier, is_ugc_path) =
            self.config
                .classify_origin(&parsed.scheme, &parsed.host, parsed.port, path_only);
        let origin_id = fingerprint_origin(&parsed.scheme, &parsed.host, parsed.port);
        // Only non-sensitive OAuth IdPs are exempt on passive URL observations (never static CDNs; SEC-12).
        let is_cdn_or_oauth_read = tier != OriginTier::TrustedSensitive
            && !is_ugc_path
            && self
                .config
                .is_oauth_idp_exempt(&parsed.scheme, &parsed.host, parsed.port);
        let ev = TaintEvent {
            ctx_id: meta.ctx_id.unwrap_or(0),
            tab_id: meta.tab_id,
            origin_id,
            tier,
            kind: TaintEventKind::ReadDomOrAxTree,
            verb: HttpVerb::Read,
            query_bytes: 0,
            is_ugc_path,
            is_cdn_or_oauth_read,
            is_allowlisted_sensitive: true,
        };
        let _ = self.evaluate_taint_join(state, meta.ctx_id, ev);
    }

    fn record_dom_hygiene_report(&self, sid: &str, report: &DomHygieneReport) {
        if report.unicode_chars_stripped > 0 {
            let mut ev = AuditEvent::new(
                AuditComponent::Cdp,
                AuditAction::Block,
                "dom_hygiene_strip_unicode",
            );
            if !sid.is_empty() {
                ev = ev.with_session_id(sid);
            }
            self.audit.record(ev);
        }
        for finding in &report.hidden_findings {
            let (action, reason) = if finding.stripped {
                (AuditAction::Block, "dom_hygiene_strip_hidden_prose")
            } else {
                (AuditAction::Audit, "dom_hygiene_audit_hidden_prose")
            };
            let mut ev = AuditEvent::new(AuditComponent::Cdp, action, reason);
            if !sid.is_empty() {
                ev = ev.with_session_id(sid);
            }
            self.audit.record(ev);
        }
    }
}

fn observe_ax_tree_sensitive_tokens(canary: &mut CanaryScanner, source_origin: u64, frame: &Value) {
    let Some(nodes) = frame
        .get("result")
        .and_then(|r| r.get("nodes"))
        .and_then(Value::as_array)
    else {
        return;
    };
    for node in nodes {
        if let Some(text) = node
            .get("name")
            .and_then(|v| v.get("value"))
            .and_then(Value::as_str)
        {
            if text.len() >= 8 {
                let _ = canary.observe_text_tokens(source_origin, text);
            }
        }
    }
}

fn is_script_or_data_scheme(url: &str) -> bool {
    let Some((scheme, _)) = url.split_once(':') else {
        return false;
    };
    matches!(
        scheme.to_ascii_lowercase().as_str(),
        "javascript" | "vbscript" | "data" | "blob"
    )
}

fn classify_optional_url(config: &PolicyConfig, url: Option<&str>) -> (u64, OriginTier, bool) {
    if let Some(u) = url {
        if let Ok(parsed) = parse_http_url(u) {
            let (path_only, _) = split_path_and_query_len(&parsed.path_and_query);
            let (tier, is_ugc) =
                config.classify_origin(&parsed.scheme, &parsed.host, parsed.port, path_only);
            let oid = fingerprint_origin(&parsed.scheme, &parsed.host, parsed.port);
            return (oid, tier, is_ugc);
        }
    }
    (0, OriginTier::UntrustedExternal, false)
}

fn split_path_and_query_len(path_and_query: &str) -> (&str, u32) {
    match path_and_query.split_once('?') {
        Some((p, q)) => (p, u32::try_from(q.len()).unwrap_or(u32::MAX)),
        None => (path_and_query, 0),
    }
}

fn classify_http_verb(method: &str) -> HttpVerb {
    if method.eq_ignore_ascii_case("GET")
        || method.eq_ignore_ascii_case("HEAD")
        || method.eq_ignore_ascii_case("OPTIONS")
    {
        HttpVerb::Read
    } else if method.eq_ignore_ascii_case("POST")
        || method.eq_ignore_ascii_case("PUT")
        || method.eq_ignore_ascii_case("DELETE")
        || method.eq_ignore_ascii_case("PATCH")
    {
        HttpVerb::Write
    } else if method.eq_ignore_ascii_case("CONNECT") {
        HttpVerb::Connect
    } else {
        HttpVerb::Other
    }
}

fn is_proxy_hop_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("proxy-connection")
        || name.eq_ignore_ascii_case("proxy-authorization")
        || name.eq_ignore_ascii_case("proxy-authenticate")
}

fn sync_target_and_session_urls(
    state: &mut FirewallState,
    conn_id: u64,
    current_sid: &str,
    effective_tid: Option<&str>,
    url: &str,
) {
    let Some(tid) = effective_tid.filter(|t| !t.is_empty()) else {
        return;
    };
    let target_key = format!("target:{tid}");
    if let Some(t_entry) = state.cdp_sessions.get_mut(&(conn_id, target_key)) {
        t_entry.current_url = Some(url.to_owned());
    }
    let linked_sids: Vec<String> = state
        .session_to_target
        .iter()
        .filter_map(|((c, s), t)| {
            if *c == conn_id && t == tid && s != current_sid {
                Some(s.clone())
            } else {
                None
            }
        })
        .collect();
    for s in linked_sids {
        if let Some(s_entry) = state.cdp_sessions.get_mut(&(conn_id, s)) {
            s_entry.current_url = Some(url.to_owned());
        }
    }
}

fn cdp_session_key(sid: &str, target_id: Option<&str>) -> String {
    if !sid.is_empty() {
        sid.to_owned()
    } else if let Some(tid) = target_id.filter(|t| !t.is_empty()) {
        format!("target:{tid}")
    } else {
        String::new()
    }
}

fn cdp_id_key(id: &Value) -> String {
    match id {
        Value::Number(n) => n.to_string(),
        Value::String(s) => format!("s:{s}"),
        other => other.to_string(),
    }
}

/// Extracts an optional explicit browser-context tag from `Proxy-Authorization`
/// (`BrowseSieve ctx=<id>`, `Bearer ctx:<id>`, or `Basic <base64(ctx:<id>:...)>`).
fn extract_proxy_auth_context(headers: &HeaderMap) -> Option<String> {
    let raw = headers
        .get(http::header::PROXY_AUTHORIZATION)?
        .to_str()
        .ok()?
        .trim();
    if let Some(rest) = raw
        .strip_prefix("BrowseSieve ")
        .or_else(|| raw.strip_prefix("browsesieve "))
    {
        let label = rest.trim().strip_prefix("ctx=").unwrap_or(rest.trim());
        return (!label.is_empty()).then(|| label.to_owned());
    }
    if let Some(rest) = raw
        .strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))
    {
        let label = rest.trim().strip_prefix("ctx:")?;
        return (!label.is_empty()).then(|| label.to_owned());
    }
    if let Some(b64) = raw
        .strip_prefix("Basic ")
        .or_else(|| raw.strip_prefix("basic "))
    {
        let decoded = decode_base64_ascii(b64.trim())?;
        let user = decoded.split(':').next()?;
        let label = user
            .strip_prefix("ctx=")
            .or_else(|| user.strip_prefix("ctx-"))
            .unwrap_or(user);
        return (!label.is_empty()).then(|| label.to_owned());
    }
    None
}

fn decode_base64_ascii(input: &str) -> Option<String> {
    let mut vals = Vec::with_capacity(input.len());
    for b in input.bytes() {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' => continue,
            _ => return None,
        };
        vals.push(v);
    }
    let mut out = Vec::with_capacity(vals.len() * 3 / 4);
    let mut i = 0;
    while i + 1 < vals.len() {
        let b0 = (vals[i] << 2) | (vals[i + 1] >> 4);
        out.push(b0);
        if i + 2 < vals.len() {
            let b1 = (vals[i + 1] << 4) | (vals[i + 2] >> 2);
            out.push(b1);
        }
        if i + 3 < vals.len() {
            let b2 = (vals[i + 2] << 6) | vals[i + 3];
            out.push(b2);
        }
        i += 4;
    }
    String::from_utf8(out).ok()
}

// =============================================================================
// Kani Formal Verification Proof Suite (4 Harnesses, Anti-Vacuity + KaPilot)
// =============================================================================
#[cfg(kani)]
mod kani_proofs {
    use super::*;

    fn symbolic_tier() -> OriginTier {
        let v: u8 = kani::any();
        kani::assume(v < 4);
        match v {
            0 => OriginTier::TrustedSensitive,
            1 => OriginTier::LocalInternal,
            2 => OriginTier::TrustedPublic,
            _ => OriginTier::UntrustedExternal,
        }
    }

    fn symbolic_kind() -> TaintEventKind {
        let v: u8 = kani::any();
        kani::assume(v < 4);
        match v {
            0 => TaintEventKind::ReadDomOrAxTree,
            1 => TaintEventKind::Navigate,
            2 => TaintEventKind::HttpRequest,
            _ => TaintEventKind::ScriptEval,
        }
    }

    fn symbolic_verb() -> HttpVerb {
        let v: u8 = kani::any();
        kani::assume(v < 4);
        match v {
            0 => HttpVerb::Read,
            1 => HttpVerb::Write,
            2 => HttpVerb::Connect,
            _ => HttpVerb::Other,
        }
    }

    fn symbolic_action() -> TaintAction {
        let v: u8 = kani::any();
        kani::assume(v < 3);
        match v {
            0 => TaintAction::Deny,
            1 => TaintAction::Prompt,
            _ => TaintAction::Webhook,
        }
    }

    fn symbolic_policy() -> KernelPolicy {
        let max_q: u32 = kani::any();
        kani::assume((1..=4).contains(&max_q));
        KernelPolicy {
            max_tainted_query_bytes: max_q,
            on_tainted_cross_origin_write: symbolic_action(),
            on_tainted_sensitive_nav: symbolic_action(),
            deny_tainted_script_eval: kani::any(),
        }
    }

    fn symbolic_event(ctx_id: u32, tab_bound: u32, origin_bound: u64) -> TaintEvent {
        let tab_id: u32 = kani::any();
        kani::assume(tab_id < tab_bound);
        let origin_id: u64 = kani::any();
        kani::assume(origin_id < origin_bound);
        let query_bytes: u32 = kani::any();
        kani::assume(query_bytes <= 5);
        TaintEvent {
            ctx_id,
            tab_id,
            origin_id,
            tier: symbolic_tier(),
            kind: symbolic_kind(),
            verb: symbolic_verb(),
            query_bytes,
            is_ugc_path: kani::any(),
            is_cdn_or_oauth_read: kani::any(),
            is_allowlisted_sensitive: kani::any(),
        }
    }

    /// Proof Class 2 — Bounded Context Non-Interference (`T = 2`, `MAX_CTX=2, MAX_PROV=2, MAX_TABS=1`).
    /// Claim: Within fixed capacity, arbitrary events in BrowserContext B (`ctx_id = 2`)
    /// never alter verdicts, taint flags, provenance count, or tab count of BrowserContext A (`ctx_id = 1`).
    #[kani::proof]
    #[kani::unwind(4)] // max loop iters = 2, +1 loop exit, +1 early-return margin
    #[kani::solver(cadical)]
    fn prove_context_non_interference() {
        const MAX_T: usize = 2;
        let policy = symbolic_policy();
        let trace_len: usize = kani::any();
        kani::assume((1..=MAX_T).contains(&trace_len));

        let mut both = TaintKernel::<2, 2, 1>::new(policy);
        let mut only_a = TaintKernel::<2, 2, 1>::new(policy);

        let mut saw_a_allowed_while_b_tainted = false;
        let mut saw_a_denied = false;

        let mut i = 0usize;
        while i < trace_len {
            let is_ctx_a: bool = kani::any();
            let cid = if is_ctx_a { 1u32 } else { 2u32 };
            // Keep tab_id == 0 (<= MAX_TABS=1) and origins <= 2 per context so capacity stays non-overflowed.
            let ev = symbolic_event(cid, 1, 2);
            let d_both = both.step(ev);
            assert!(!both.is_overflowed());
            if is_ctx_a {
                let d_a = only_a.step(ev);
                assert_eq!(d_both, d_a);
                if d_a == TaintDecision::Allow
                    && (both.context_taint_flags(2) & TAINT_FLAG_READ_UNTRUSTED) != 0
                {
                    saw_a_allowed_while_b_tainted = true;
                }
                if matches!(d_a, TaintDecision::Deny(_)) {
                    saw_a_denied = true;
                }
            }
            i += 1;
        }

        assert_eq!(both.context_taint_flags(1), only_a.context_taint_flags(1));
        assert_eq!(
            both.context_provenance_len(1),
            only_a.context_provenance_len(1)
        );
        assert_eq!(both.context_tab_len(1), only_a.context_tab_len(1));

        kani::cover!(
            saw_a_allowed_while_b_tainted,
            "context A allowed while context B tainted"
        );
        kani::cover!(saw_a_denied, "context A denial path reachable");

        #[cfg(vacuity_probe)]
        assert!(false);
    }

    /// Proof Class 2 — Fail-Closed Capacity Overflow Saturation (`MAX_CTX=2, MAX_PROV=2, MAX_TABS=2`).
    /// Claim: Exceeding `MAX_CTX`, `MAX_TABS`, or `MAX_PROV` never evicts prior provenance,
    /// permanently latches `overflow = true`, and denies every subsequent symbolic event
    /// with `TaintDecision::Deny(TaintDenyReason::CapacityExhausted)`.
    #[kani::proof]
    #[kani::unwind(5)] // max loop iters = 2, +1 loop exit, +2 break/early-return margin
    #[kani::solver(cadical)]
    fn prove_fail_closed_capacity_overflow() {
        let mut kernel = TaintKernel::<2, 2, 2>::new(KernelPolicy::default());
        let mode: u8 = kani::any();
        kani::assume(mode < 3);

        let mut saw_ctx_overflow = false;
        let mut saw_tab_overflow = false;
        let mut saw_prov_overflow = false;

        if mode == 0 {
            for cid in [1u32, 2u32] {
                let ev = TaintEvent {
                    ctx_id: cid,
                    tab_id: 1,
                    origin_id: 10,
                    tier: OriginTier::TrustedPublic,
                    kind: TaintEventKind::Navigate,
                    verb: HttpVerb::Read,
                    query_bytes: 0,
                    is_ugc_path: false,
                    is_cdn_or_oauth_read: false,
                    is_allowlisted_sensitive: false,
                };
                assert_eq!(kernel.step(ev), TaintDecision::Allow);
            }
            let third_ctx = TaintEvent {
                ctx_id: 3,
                tab_id: 1,
                origin_id: 10,
                tier: OriginTier::TrustedPublic,
                kind: TaintEventKind::Navigate,
                verb: HttpVerb::Read,
                query_bytes: 0,
                is_ugc_path: false,
                is_cdn_or_oauth_read: false,
                is_allowlisted_sensitive: false,
            };
            assert_eq!(
                kernel.step(third_ctx),
                TaintDecision::Deny(TaintDenyReason::CapacityExhausted)
            );
            assert!(kernel.is_overflowed());
            saw_ctx_overflow = true;
        } else if mode == 1 {
            for tid in [1u32, 2u32] {
                let ev = TaintEvent {
                    ctx_id: 1,
                    tab_id: tid,
                    origin_id: 10,
                    tier: OriginTier::TrustedPublic,
                    kind: TaintEventKind::Navigate,
                    verb: HttpVerb::Read,
                    query_bytes: 0,
                    is_ugc_path: false,
                    is_cdn_or_oauth_read: false,
                    is_allowlisted_sensitive: false,
                };
                assert_eq!(kernel.step(ev), TaintDecision::Allow);
            }
            let third_tab = TaintEvent {
                ctx_id: 1,
                tab_id: 3,
                origin_id: 10,
                tier: OriginTier::TrustedPublic,
                kind: TaintEventKind::Navigate,
                verb: HttpVerb::Read,
                query_bytes: 0,
                is_ugc_path: false,
                is_cdn_or_oauth_read: false,
                is_allowlisted_sensitive: false,
            };
            assert_eq!(
                kernel.step(third_tab),
                TaintDecision::Deny(TaintDenyReason::CapacityExhausted)
            );
            assert!(kernel.is_overflowed());
            saw_tab_overflow = true;
        } else {
            for oid in [100u64, 200u64] {
                let ev = TaintEvent {
                    ctx_id: 1,
                    tab_id: 1,
                    origin_id: oid,
                    tier: OriginTier::UntrustedExternal,
                    kind: TaintEventKind::ReadDomOrAxTree,
                    verb: HttpVerb::Read,
                    query_bytes: 0,
                    is_ugc_path: false,
                    is_cdn_or_oauth_read: false,
                    is_allowlisted_sensitive: false,
                };
                assert_eq!(kernel.step(ev), TaintDecision::Allow);
            }
            let third_prov = TaintEvent {
                ctx_id: 1,
                tab_id: 1,
                origin_id: 300,
                tier: OriginTier::UntrustedExternal,
                kind: TaintEventKind::ReadDomOrAxTree,
                verb: HttpVerb::Read,
                query_bytes: 0,
                is_ugc_path: false,
                is_cdn_or_oauth_read: false,
                is_allowlisted_sensitive: false,
            };
            assert_eq!(
                kernel.step(third_prov),
                TaintDecision::Deny(TaintDenyReason::CapacityExhausted)
            );
            assert!(kernel.is_overflowed());
            assert!(kernel.context_has_provenance(1, 100));
            assert!(kernel.context_has_provenance(1, 200));
            assert!(!kernel.context_has_provenance(1, 300));
            saw_prov_overflow = true;
        }

        let next_cid: u32 = kani::any();
        kani::assume(next_cid < 4);
        let follow_up = symbolic_event(next_cid, 4, 4);
        assert_eq!(
            kernel.step(follow_up),
            TaintDecision::Deny(TaintDenyReason::CapacityExhausted)
        );
        assert!(kernel.is_overflowed());

        kani::cover!(saw_ctx_overflow, "context capacity overflow reachable");
        kani::cover!(saw_tab_overflow, "tab capacity overflow reachable");
        kani::cover!(saw_prov_overflow, "provenance capacity overflow reachable");

        #[cfg(vacuity_probe)]
        assert!(false);
    }

    /// Proof Class 2 — Bounded Equivalence Against Zero-Shared-Code Declarative Oracle
    /// (universal prefix length `trace_len ∈ 1..=2`, `TaintKernel<2, 1, 1>`).
    /// Claim: On every trace prefix of length `1..=2`, `TaintKernel::step()` matches
    /// `evaluate_trace_oracle` on `(decision, taint_flags, overflow)`.
    #[kani::proof]
    #[kani::unwind(4)] // max loop iters = 2 (outer + nested oracle scan), +2 break/exit margin
    #[kani::solver(cadical)]
    fn prove_bounded_trace_equivalence() {
        const MAX_T: usize = 2;
        let policy = symbolic_policy();
        let trace_len: usize = kani::any();
        kani::assume((1..=MAX_T).contains(&trace_len));

        let dummy = TaintEvent {
            ctx_id: 0,
            tab_id: 0,
            origin_id: 0,
            tier: OriginTier::TrustedPublic,
            kind: TaintEventKind::Navigate,
            verb: HttpVerb::Read,
            query_bytes: 0,
            is_ugc_path: false,
            is_cdn_or_oauth_read: false,
            is_allowlisted_sensitive: false,
        };
        let mut trace = [dummy; MAX_T];
        let mut i = 0usize;
        while i < trace_len {
            let cid: u32 = kani::any();
            kani::assume(cid < 3);
            trace[i] = symbolic_event(cid, 2, 2);
            i += 1;
        }

        let mut kernel = TaintKernel::<2, 1, 1>::new(policy);
        let mut last_decision = TaintDecision::Allow;
        let mut step = 0usize;
        while step < trace_len {
            last_decision = kernel.step(trace[step]);
            step += 1;
        }

        let expected = evaluate_trace_oracle::<2, 1, 1>(&trace[..trace_len], policy);
        let last_ctx = trace[trace_len - 1].ctx_id;
        assert_eq!(last_decision, expected.decision);
        assert_eq!(kernel.context_taint_flags(last_ctx), expected.taint_flags);
        assert_eq!(kernel.is_overflowed(), expected.overflow);

        kani::cover!(
            trace_len == 1 && last_decision == TaintDecision::Allow,
            "t=0 allow reachable"
        );
        kani::cover!(
            last_decision == TaintDecision::Deny(TaintDenyReason::TaintedCrossOriginWrite),
            "tainted cross-origin write deny reachable"
        );
        kani::cover!(
            last_decision == TaintDecision::Deny(TaintDenyReason::TaintedSameOriginUgcWrite),
            "tainted same-origin UGC write deny reachable"
        );
        kani::cover!(
            last_decision == TaintDecision::Deny(TaintDenyReason::TaintedSensitiveNav),
            "tainted sensitive nav deny reachable"
        );
        kani::cover!(
            last_decision == TaintDecision::Deny(TaintDenyReason::TaintedOversizedQuery),
            "tainted oversized query deny reachable"
        );
        kani::cover!(
            last_decision == TaintDecision::Deny(TaintDenyReason::TaintedScriptEval),
            "tainted script eval deny reachable"
        );
        kani::cover!(
            last_decision == TaintDecision::Deny(TaintDenyReason::CapacityExhausted),
            "capacity exhausted deny reachable"
        );

        #[cfg(vacuity_probe)]
        assert!(false);
    }

    /// Proof Class 1 & 3 — Base Case + One-Step Inductive Invariant & Monotonicity Proof.
    /// Claim: `TaintKernel::new()` establishes `rep_invariant()` and `t = 0` strong-past;
    /// from ANY valid symbolic kernel state satisfying `rep_invariant()`, `step(ev)` preserves
    /// `rep_invariant()`, preserves `overflow` monotonicity, preserves `Once` taint monotonicity,
    /// and never evicts previously recorded provenance entries.
    #[kani::proof]
    #[kani::unwind(5)] // CAP = 2; +3 margin for nested uniqueness scan & break
    #[kani::solver(cadical)]
    fn prove_inductive_rep_invariant_and_t0_recurrence() {
        let policy = symbolic_policy();

        // Base case I(s_0) + t = 0 strong-past check.
        let mut init = TaintKernel::<2, 2, 2>::new(policy);
        assert!(init.rep_invariant());
        assert!(!init.is_overflowed());
        assert_eq!(init.step_count(), 0);
        let first_ev = symbolic_event(0, 1, 1);
        assert_eq!(
            init.step(first_ev),
            TaintDecision::Allow,
            "at t=0 strong-past, first within-capacity event is never pre-tainted"
        );

        // Arbitrary symbolic state satisfying rep_invariant().
        let mut kernel = TaintKernel::<2, 2, 2>::new(policy);
        let sc: u64 = kani::any();
        kani::assume(sc <= 8);
        kernel.step_count = sc;
        kernel.overflow = kani::any();
        kernel.ctx_len = kani::any();
        kani::assume((kernel.ctx_len as usize) <= 2);

        let mut c = 0usize;
        while c < 2 {
            if c < kernel.ctx_len as usize {
                let cid: u32 = kani::any();
                kani::assume(cid < 3);
                kernel.contexts[c].active = true;
                kernel.contexts[c].ctx_id = cid;
                kernel.contexts[c].taint_flags = kani::any::<u32>() & 0x0F;
                kernel.contexts[c].prov_len = kani::any();
                kernel.contexts[c].tab_len = kani::any();
                kani::assume((kernel.contexts[c].prov_len as usize) <= 2);
                kani::assume((kernel.contexts[c].tab_len as usize) <= 2);
                let mut p = 0usize;
                while p < 2 {
                    let po: u64 = kani::any();
                    kani::assume(po < 4);
                    kernel.contexts[c].prov_origins[p] = po;
                    p += 1;
                }
                let mut t = 0usize;
                while t < 2 {
                    if t < kernel.contexts[c].tab_len as usize {
                        let to: u64 = kani::any();
                        kani::assume(to < 4);
                        let tid: u32 = kani::any();
                        kani::assume(tid < 3);
                        kernel.contexts[c].tabs[t] = TabSlot {
                            origin_id: to,
                            tab_id: tid,
                            tier: symbolic_tier(),
                            saw_ugc_read: kani::any(),
                            saw_write: kani::any(),
                            occupied: true,
                        };
                    }
                    t += 1;
                }
            }
            c += 1;
        }

        kani::assume(kernel.rep_invariant());
        kani::cover!(
            !kernel.is_overflowed() && kernel.ctx_len == 1,
            "valid inductive state satisfiable"
        );

        let was_overflow = kernel.is_overflowed();
        let prev_flags_0 = kernel.context_taint_flags(0);
        let prev_prov_len_0 = kernel.context_provenance_len(0);

        let next_cid: u32 = kani::any();
        kani::assume(next_cid < 3);
        let ev = symbolic_event(next_cid, 3, 4);
        let decision = kernel.step(ev);

        assert!(kernel.rep_invariant());
        if was_overflow {
            assert!(kernel.is_overflowed());
            assert_eq!(
                decision,
                TaintDecision::Deny(TaintDenyReason::CapacityExhausted)
            );
        }
        let next_flags_0 = kernel.context_taint_flags(0);
        assert_eq!(next_flags_0 & prev_flags_0, prev_flags_0);
        assert!(kernel.context_provenance_len(0) >= prev_prov_len_0);

        kani::cover!(
            !was_overflow && kernel.is_overflowed(),
            "fresh overflow latch transition reachable"
        );
        kani::cover!(
            decision == TaintDecision::Allow && (next_flags_0 & TAINT_FLAG_READ_UNTRUSTED) != 0,
            "fresh taint transition reachable"
        );

        #[cfg(vacuity_probe)]
        assert!(false);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    fn make_ev(
        ctx_id: u32,
        tab_id: u32,
        origin_id: u64,
        tier: OriginTier,
        kind: TaintEventKind,
        verb: HttpVerb,
    ) -> TaintEvent {
        TaintEvent {
            ctx_id,
            tab_id,
            origin_id,
            tier,
            kind,
            verb,
            query_bytes: 0,
            is_ugc_path: false,
            is_cdn_or_oauth_read: false,
            is_allowlisted_sensitive: false,
        }
    }

    // Regression caught: INV-02 — TaintSession occupies <= 2,048 bytes and
    // evaluates transitions in strictly < 0.2 ms (200 µs).
    #[test]
    fn taint_session_fits_under_2kb_and_evaluates_under_200_microseconds() {
        let size = core::mem::size_of::<TaintSession>();
        assert!(
            size <= 2048,
            "TaintSession size {size} bytes exceeded 2,048-byte budget"
        );

        let mut session = TaintSession::new(KernelPolicy::default());
        let ev = make_ev(
            0,
            1,
            0xCAFE,
            OriginTier::UntrustedExternal,
            TaintEventKind::HttpRequest,
            HttpVerb::Read,
        );
        const ITERS: usize = 10_000;
        let start = Instant::now();
        for _ in 0..ITERS {
            let _ = session.step(ev);
        }
        let avg_us = start.elapsed().as_secs_f64() * 1_000_000.0 / (ITERS as f64);
        assert!(
            avg_us < 200.0,
            "TaintSession::step average latency {avg_us:.3} µs exceeded 200 µs (0.2 ms) budget"
        );
    }

    // Regression caught: INV-03 — 16 distinct tainting origins succeed, 17th
    // latches overflow = true permanently with zero eviction and denies forever.
    #[test]
    fn taint_session_17th_distinct_tainting_origin_latches_fail_closed_with_zero_eviction() {
        let mut session = TaintSession::new(KernelPolicy::default());
        for i in 0..16u64 {
            let ev = make_ev(
                0,
                1,
                1_000 + i,
                OriginTier::UntrustedExternal,
                TaintEventKind::ReadDomOrAxTree,
                HttpVerb::Read,
            );
            assert_eq!(session.step(ev), TaintDecision::Allow);
            assert!(!session.is_overflowed());
        }
        assert_eq!(session.context_provenance_len(0), 16);

        // Revisiting an already-recorded origin does NOT overflow.
        let revisit = make_ev(
            0,
            1,
            1_000,
            OriginTier::UntrustedExternal,
            TaintEventKind::ReadDomOrAxTree,
            HttpVerb::Read,
        );
        assert_eq!(session.step(revisit), TaintDecision::Allow);

        // 17th distinct tainting origin permanently latches overflow!
        let seventeenth = make_ev(
            0,
            1,
            2_000,
            OriginTier::UntrustedExternal,
            TaintEventKind::ReadDomOrAxTree,
            HttpVerb::Read,
        );
        assert_eq!(
            session.step(seventeenth),
            TaintDecision::Deny(TaintDenyReason::CapacityExhausted)
        );
        assert!(session.is_overflowed());
        // Zero FIFO/LRU eviction: all 16 original origins remain intact.
        for i in 0..16u64 {
            assert!(session.context_has_provenance(0, 1_000 + i));
        }
        assert!(!session.context_has_provenance(0, 2_000));

        // Even a benign TrustedPublic read fails closed forever once overflow latches.
        let benign = make_ev(
            0,
            1,
            999,
            OriginTier::TrustedPublic,
            TaintEventKind::Navigate,
            HttpVerb::Read,
        );
        assert_eq!(
            session.step(benign),
            TaintDecision::Deny(TaintDenyReason::CapacityExhausted)
        );
    }

    // Regression caught: Same-origin UGC read on TrustedSensitive taints the
    // context and blocks subsequent same-origin writes with TaintedSameOriginUgcWrite,
    // while clean same-origin TrustedSensitive writes remain permitted.
    #[test]
    fn taint_session_distinguishes_clean_same_origin_write_from_ugc_same_origin_write() {
        let mut clean = TaintSession::new(KernelPolicy::default());
        assert_eq!(
            clean.step(make_ev(
                0,
                1,
                500,
                OriginTier::TrustedSensitive,
                TaintEventKind::Navigate,
                HttpVerb::Read,
            )),
            TaintDecision::Allow
        );
        assert_eq!(
            clean.step(make_ev(
                0,
                1,
                500,
                OriginTier::TrustedSensitive,
                TaintEventKind::HttpRequest,
                HttpVerb::Write,
            )),
            TaintDecision::Allow
        );

        let mut ugc = TaintSession::new(KernelPolicy::default());
        let mut read_issue = make_ev(
            0,
            1,
            500,
            OriginTier::TrustedSensitive,
            TaintEventKind::ReadDomOrAxTree,
            HttpVerb::Read,
        );
        read_issue.is_ugc_path = true;
        assert_eq!(ugc.step(read_issue), TaintDecision::Allow);
        assert_ne!(ugc.context_taint_flags(0) & TAINT_FLAG_READ_UGC, 0);

        let post_same_origin = make_ev(
            0,
            1,
            500,
            OriginTier::TrustedSensitive,
            TaintEventKind::HttpRequest,
            HttpVerb::Write,
        );
        assert_eq!(
            ugc.step(post_same_origin),
            TaintDecision::Deny(TaintDenyReason::TaintedSameOriginUgcWrite)
        );
    }

    // Regression caught: Prompt and Webhook actions both fail closed in headless M2,
    // and OAuth/CDN read exemptions permit read-only subresource/OAuth GETs even when
    // tainted while never exempting state-changing POST writes.
    #[test]
    fn taint_session_fails_closed_on_prompt_and_webhook_and_scopes_oauth_cdn_to_reads() {
        for action in [TaintAction::Deny, TaintAction::Prompt, TaintAction::Webhook] {
            let policy = KernelPolicy {
                max_tainted_query_bytes: 64,
                on_tainted_cross_origin_write: action,
                on_tainted_sensitive_nav: action,
                deny_tainted_script_eval: true,
            };
            let mut s = TaintSession::new(policy);
            assert_eq!(
                s.step(make_ev(
                    0,
                    1,
                    11,
                    OriginTier::UntrustedExternal,
                    TaintEventKind::Navigate,
                    HttpVerb::Read,
                )),
                TaintDecision::Allow
            );

            // Tainted cross-origin write denies under all 3 TaintAction variants.
            assert_eq!(
                s.step(make_ev(
                    0,
                    1,
                    22,
                    OriginTier::TrustedSensitive,
                    TaintEventKind::HttpRequest,
                    HttpVerb::Write,
                )),
                TaintDecision::Deny(TaintDenyReason::TaintedCrossOriginWrite)
            );

            // Tainted sensitive nav denies under all 3 TaintAction variants.
            assert_eq!(
                s.step(make_ev(
                    0,
                    1,
                    22,
                    OriginTier::TrustedSensitive,
                    TaintEventKind::Navigate,
                    HttpVerb::Read,
                )),
                TaintDecision::Deny(TaintDenyReason::TaintedSensitiveNav)
            );

            // OAuth/CDN read exemption allows GET even with large OAuth query string.
            let mut oauth_get = make_ev(
                0,
                1,
                22,
                OriginTier::TrustedSensitive,
                TaintEventKind::HttpRequest,
                HttpVerb::Read,
            );
            oauth_get.query_bytes = 256;
            oauth_get.is_cdn_or_oauth_read = true;
            assert_eq!(s.step(oauth_get), TaintDecision::Allow);

            // Setting is_cdn_or_oauth_read on a POST write must NOT bypass write gating!
            let mut fake_oauth_post = oauth_get;
            fake_oauth_post.verb = HttpVerb::Write;
            assert_eq!(
                s.step(fake_oauth_post),
                TaintDecision::Deny(TaintDenyReason::TaintedCrossOriginWrite)
            );
        }
    }

    // Regression caught: The exact #[cfg(any(kani, test))] declarative oracle
    // (`evaluate_trace_oracle`) and `rep_invariant()` must match `TaintKernel::step()`
    // across 1,000 randomized traces offline in `cargo test`.
    #[test]
    fn taint_kernel_matches_kani_oracle_and_rep_invariant_over_1000_cases() {
        let mut rng = fastrand::Rng::with_seed(0xCA11_02AC_1E01);
        for case in 0..1_000usize {
            let policy = KernelPolicy {
                max_tainted_query_bytes: rng.u32(1..=1024),
                on_tainted_cross_origin_write: match rng.u8(0..3) {
                    0 => TaintAction::Deny,
                    1 => TaintAction::Prompt,
                    _ => TaintAction::Webhook,
                },
                on_tainted_sensitive_nav: match rng.u8(0..3) {
                    0 => TaintAction::Deny,
                    1 => TaintAction::Prompt,
                    _ => TaintAction::Webhook,
                },
                deny_tainted_script_eval: rng.bool(),
            };
            let len = rng.usize(1..=16);
            let mut trace = Vec::with_capacity(len);
            for _ in 0..len {
                trace.push(TaintEvent {
                    ctx_id: rng.u32(0..3),
                    tab_id: rng.u32(0..3),
                    origin_id: rng.u64(0..4),
                    tier: match rng.u8(0..4) {
                        0 => OriginTier::TrustedSensitive,
                        1 => OriginTier::LocalInternal,
                        2 => OriginTier::TrustedPublic,
                        _ => OriginTier::UntrustedExternal,
                    },
                    kind: match rng.u8(0..4) {
                        0 => TaintEventKind::ReadDomOrAxTree,
                        1 => TaintEventKind::Navigate,
                        2 => TaintEventKind::HttpRequest,
                        _ => TaintEventKind::ScriptEval,
                    },
                    verb: match rng.u8(0..4) {
                        0 => HttpVerb::Read,
                        1 => HttpVerb::Write,
                        2 => HttpVerb::Connect,
                        _ => HttpVerb::Other,
                    },
                    query_bytes: if rng.bool() { rng.u32(0..=1500) } else { 0 },
                    is_ugc_path: rng.bool(),
                    is_cdn_or_oauth_read: rng.bool(),
                    is_allowlisted_sensitive: rng.bool(),
                });
            }

            let mut kernel = TaintKernel::<2, 2, 2>::new(policy);
            assert!(kernel.rep_invariant());
            let mut last_decision = TaintDecision::Allow;
            for &ev in &trace {
                last_decision = kernel.step(ev);
                assert!(
                    kernel.rep_invariant(),
                    "rep_invariant broken on case {case}"
                );
            }
            let oracle = evaluate_trace_oracle::<2, 2, 2>(&trace, policy);
            let last_ctx = trace[len - 1].ctx_id;
            assert_eq!(
                last_decision, oracle.decision,
                "decision mismatch on case {case}"
            );
            assert_eq!(
                kernel.context_taint_flags(last_ctx),
                oracle.taint_flags,
                "taint_flags mismatch on case {case}"
            );
            assert_eq!(
                kernel.is_overflowed(),
                oracle.overflow,
                "overflow mismatch on case {case}"
            );
        }
    }

    // Regression caught (DD-04): A poisoned SessionFirewall mutex must fail closed
    // across EgressHook and CdpHook instead of panicking or permitting traffic.
    #[test]
    fn session_firewall_poisoned_mutex_fails_closed() {
        use crate::audit::NoopAuditSink;
        use crate::egress_proxy::parse_http_url;
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};

        let fw = Arc::new(SessionFirewall::new(
            Arc::new(PolicyConfig::default()),
            Arc::new(NoopAuditSink),
        ));
        let fw_poison = Arc::clone(&fw);
        let _ = std::thread::spawn(move || {
            let _guard = fw_poison.state.lock().unwrap();
            panic!("intentional poison");
        })
        .join();

        assert!(fw.is_overflowed());
        assert!(fw.is_any_context_tainted());
        let req_ctx = EgressRequestContext {
            method: "GET".to_owned(),
            url: parse_http_url("http://example.com/").unwrap(),
            is_websocket_upgrade: false,
            resolved_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 80),
            headers: HeaderMap::new(),
            body: bytes::Bytes::new(),
        };
        assert_eq!(
            fw.on_request(&req_ctx),
            HookDecision::Deny {
                reason: "firewall_lock_poisoned".to_owned()
            }
        );
        let cdp_ctx = CdpCommandContext {
            id: None,
            session_id: None,
            target_id: None,
            method: "Page.navigate".to_owned(),
            params: None,
            nested_in_send_message: false,
        };
        assert_eq!(
            fw.on_client_command_for_conn(1, &cdp_ctx),
            HookDecision::Deny {
                reason: "firewall_lock_poisoned".to_owned()
            }
        );
    }

    // Regression caught: Proxy-Authorization header context parser supports
    // BrowseSieve, Bearer, and Basic schemes while ignoring missing/malformed headers.
    #[test]
    fn extract_proxy_auth_context_parses_explicit_tags_cleanly() {
        use http::HeaderValue;
        let mut h = HeaderMap::new();
        h.insert(
            http::header::PROXY_AUTHORIZATION,
            HeaderValue::from_static("BrowseSieve ctx=ctx-alpha"),
        );
        assert_eq!(extract_proxy_auth_context(&h).as_deref(), Some("ctx-alpha"));

        h.insert(
            http::header::PROXY_AUTHORIZATION,
            HeaderValue::from_static("Bearer ctx:ctx-beta"),
        );
        assert_eq!(extract_proxy_auth_context(&h).as_deref(), Some("ctx-beta"));

        // Basic base64("ctx=ctx-gamma:unused") = "Y3R4PWN0eC1nYW1tYTp1bnVzZWQ="
        h.insert(
            http::header::PROXY_AUTHORIZATION,
            HeaderValue::from_static("Basic Y3R4PWN0eC1nYW1tYTp1bnVzZWQ="),
        );
        assert_eq!(extract_proxy_auth_context(&h).as_deref(), Some("ctx-gamma"));
    }

    // Regression caught (F-003): TaintKernel::record_approved_event commits
    // webhook-approved TrustedSensitive and UntrustedExternal transitions into
    // taint_flags, tab slots (enforcing MAX_TABS), and non-evicting provenance
    // (enforcing MAX_PROV) while preserving rep_invariant() at every step.
    #[test]
    fn record_approved_event_commits_flags_tabs_provenance_and_preserves_rep_invariant() {
        let mut kernel = TaintSession::new(KernelPolicy::default());
        assert!(kernel.rep_invariant());

        // 1. UGC-only read taints ctx 0 with TAINT_FLAG_READ_UGC only.
        let ugc_ev = TaintEvent {
            ctx_id: 0,
            tab_id: 1,
            origin_id: 100,
            tier: OriginTier::TrustedSensitive,
            kind: TaintEventKind::ReadDomOrAxTree,
            verb: HttpVerb::Read,
            query_bytes: 0,
            is_ugc_path: true,
            is_cdn_or_oauth_read: false,
            is_allowlisted_sensitive: true,
        };
        assert_eq!(kernel.step(ugc_ev), TaintDecision::Allow);
        assert_eq!(kernel.context_taint_flags(0) & TAINT_FLAG_READ_UNTRUSTED, 0);
        assert!(kernel.rep_invariant());

        // 2. Webhook-approved TrustedSensitive navigation sets TAINT_FLAG_OBSERVED_SENSITIVE
        //    and allocates tab_id 2.
        let nav_ev = TaintEvent {
            ctx_id: 0,
            tab_id: 2,
            origin_id: 200,
            tier: OriginTier::TrustedSensitive,
            kind: TaintEventKind::Navigate,
            verb: HttpVerb::Read,
            query_bytes: 0,
            is_ugc_path: false,
            is_cdn_or_oauth_read: false,
            is_allowlisted_sensitive: false,
        };
        assert_eq!(kernel.record_approved_event(nav_ev), TaintDecision::Allow);
        assert_ne!(
            kernel.context_taint_flags(0) & TAINT_FLAG_OBSERVED_SENSITIVE,
            0
        );
        assert_eq!(kernel.context_tab_len(0), 2);
        assert!(kernel.rep_invariant());

        // 3. Webhook-approved UntrustedExternal POSTs set TAINT_FLAG_READ_UNTRUSTED +
        //    TAINT_FLAG_WRITTEN_SAME_ORIGIN, record distinct prov_origins, and latch
        //    CapacityExhausted on the (DEFAULT_MAX_PROV + 1)-th distinct tainting origin.
        for i in 0..DEFAULT_MAX_PROV {
            let write_ev = TaintEvent {
                ctx_id: 0,
                tab_id: 2,
                origin_id: 1000 + i as u64,
                tier: OriginTier::UntrustedExternal,
                kind: TaintEventKind::HttpRequest,
                verb: HttpVerb::Write,
                query_bytes: 0,
                is_ugc_path: false,
                is_cdn_or_oauth_read: false,
                is_allowlisted_sensitive: false,
            };
            let res = kernel.record_approved_event(write_ev);
            assert!(kernel.rep_invariant());
            // Provenance slot 0 was already occupied by origin 100 (UGC read), so
            // slots 1..15 fit origins 1000..1014 and index 15 (17th distinct origin) overflows.
            if i < DEFAULT_MAX_PROV - 1 {
                assert_eq!(res, TaintDecision::Allow);
                assert_ne!(kernel.context_taint_flags(0) & TAINT_FLAG_READ_UNTRUSTED, 0);
                assert_ne!(
                    kernel.context_taint_flags(0) & TAINT_FLAG_WRITTEN_SAME_ORIGIN,
                    0
                );
            } else {
                assert_eq!(res, TaintDecision::Deny(TaintDenyReason::CapacityExhausted));
                assert!(kernel.is_overflowed());
            }
        }
        assert!(kernel.rep_invariant());

        // 4. MAX_TABS overflow via record_approved_event latches CapacityExhausted cleanly.
        let mut tab_kernel = TaintSession::new(KernelPolicy::default());
        for tid in 1..=(DEFAULT_MAX_TABS as u32 + 1) {
            let ev = TaintEvent {
                ctx_id: 0,
                tab_id: tid,
                origin_id: 500,
                tier: OriginTier::TrustedSensitive,
                kind: TaintEventKind::Navigate,
                verb: HttpVerb::Read,
                query_bytes: 0,
                is_ugc_path: false,
                is_cdn_or_oauth_read: false,
                is_allowlisted_sensitive: false,
            };
            let res = tab_kernel.record_approved_event(ev);
            assert!(tab_kernel.rep_invariant());
            if (tid as usize) <= DEFAULT_MAX_TABS {
                assert_eq!(res, TaintDecision::Allow);
            } else {
                assert_eq!(res, TaintDecision::Deny(TaintDenyReason::CapacityExhausted));
                assert!(tab_kernel.is_overflowed());
            }
        }
    }
}
