#![forbid(unsafe_code)]
//! Shrinking property-based differential test suite (`>= 1,000` cases per
//! property) verifying [`TaintKernel`] against an independent declarative
//! reference model, context non-interference, fail-closed capacity saturation,
//! `t = 0` strong-past semantics, and headless `Prompt`/`Webhook` fail-closed
//! equivalence (INV-03, INV-04, INV-05).
//!
//! Uses deterministic seeded PRNG (`fastrand`) with automatic delta-debugging
//! trace shrinking so any counterexample shrinks to a minimal reproducing trace
//! while staying 100% compatible with `rustc 1.85.1` offline in `browsesieve-test:0`.

use browsesieve::config::{OriginTier, TaintAction};
use browsesieve::taint_engine::{
    HttpVerb, KernelPolicy, TaintDecision, TaintDenyReason, TaintEvent, TaintEventKind,
    TaintKernel, TaintSession, TAINT_FLAG_OBSERVED_SENSITIVE, TAINT_FLAG_READ_UGC,
    TAINT_FLAG_READ_UNTRUSTED, TAINT_FLAG_WRITTEN_SAME_ORIGIN,
};

fn gen_tier(rng: &mut fastrand::Rng) -> OriginTier {
    match rng.u8(0..4) {
        0 => OriginTier::TrustedSensitive,
        1 => OriginTier::LocalInternal,
        2 => OriginTier::TrustedPublic,
        _ => OriginTier::UntrustedExternal,
    }
}

fn gen_kind(rng: &mut fastrand::Rng) -> TaintEventKind {
    match rng.u8(0..4) {
        0 => TaintEventKind::ReadDomOrAxTree,
        1 => TaintEventKind::Navigate,
        2 => TaintEventKind::HttpRequest,
        _ => TaintEventKind::ScriptEval,
    }
}

fn gen_verb(rng: &mut fastrand::Rng) -> HttpVerb {
    match rng.u8(0..4) {
        0 => HttpVerb::Read,
        1 => HttpVerb::Write,
        2 => HttpVerb::Connect,
        _ => HttpVerb::Other,
    }
}

fn gen_action(rng: &mut fastrand::Rng) -> TaintAction {
    match rng.u8(0..3) {
        0 => TaintAction::Deny,
        1 => TaintAction::Prompt,
        _ => TaintAction::Webhook,
    }
}

fn gen_policy(rng: &mut fastrand::Rng) -> KernelPolicy {
    KernelPolicy {
        max_tainted_query_bytes: rng.u32(1..=1024),
        on_tainted_cross_origin_write: gen_action(rng),
        on_tainted_sensitive_nav: gen_action(rng),
        deny_tainted_script_eval: rng.bool(),
    }
}

fn gen_event(
    rng: &mut fastrand::Rng,
    max_ctx_id: u32,
    max_tab_id: u32,
    max_origin_id: u64,
) -> TaintEvent {
    TaintEvent {
        ctx_id: rng.u32(0..max_ctx_id),
        tab_id: rng.u32(0..max_tab_id),
        origin_id: rng.u64(0..max_origin_id),
        tier: gen_tier(rng),
        kind: gen_kind(rng),
        verb: gen_verb(rng),
        query_bytes: if rng.bool() { rng.u32(0..=1500) } else { 0 },
        is_ugc_path: rng.bool(),
        is_cdn_or_oauth_read: rng.bool(),
        is_allowlisted_sensitive: rng.bool(),
    }
}

/// Independent unoptimized declarative oracle over arbitrary traces for
/// integration-level differential property testing (zero shared helper code).
fn declarative_oracle<const MAX_CTX: usize, const MAX_PROV: usize, const MAX_TABS: usize>(
    trace: &[TaintEvent],
    policy: KernelPolicy,
) -> (Vec<TaintDecision>, Vec<u32>, bool) {
    use std::collections::{HashMap, HashSet};

    let mut decisions = Vec::with_capacity(trace.len());
    let mut final_flags_per_step = Vec::with_capacity(trace.len());

    let mut overflow = false;
    let mut active_ctxs: HashSet<u32> = HashSet::new();
    let mut ctx_tabs: HashMap<u32, HashMap<u32, u64>> = HashMap::new();
    let mut ctx_prov: HashMap<u32, HashSet<u64>> = HashMap::new();
    let mut ctx_flags: HashMap<u32, u32> = HashMap::new();
    let mut accepted_count = 0u64;

    for &ev in trace {
        if overflow {
            decisions.push(TaintDecision::Deny(TaintDenyReason::CapacityExhausted));
            final_flags_per_step.push(*ctx_flags.get(&ev.ctx_id).unwrap_or(&0));
            continue;
        }

        if !active_ctxs.contains(&ev.ctx_id) {
            if active_ctxs.len() >= MAX_CTX {
                overflow = true;
                decisions.push(TaintDecision::Deny(TaintDenyReason::CapacityExhausted));
                final_flags_per_step.push(*ctx_flags.get(&ev.ctx_id).unwrap_or(&0));
                continue;
            }
            active_ctxs.insert(ev.ctx_id);
        }

        let tabs = ctx_tabs.entry(ev.ctx_id).or_default();
        let prev_tab_origin = if let Some(&orig) = tabs.get(&ev.tab_id) {
            Some(orig)
        } else {
            if tabs.len() >= MAX_TABS {
                overflow = true;
                decisions.push(TaintDecision::Deny(TaintDenyReason::CapacityExhausted));
                final_flags_per_step.push(*ctx_flags.get(&ev.ctx_id).unwrap_or(&0));
                continue;
            }
            tabs.insert(ev.tab_id, ev.origin_id);
            None
        };

        let flags = *ctx_flags.get(&ev.ctx_id).unwrap_or(&0);
        let was_untrusted = (flags & TAINT_FLAG_READ_UNTRUSTED) != 0;
        let was_ugc = (flags & TAINT_FLAG_READ_UGC) != 0;
        let was_tainted = accepted_count > 0 && (was_untrusted || was_ugc);
        let exempt_read =
            ev.is_cdn_or_oauth_read && matches!(ev.verb, HttpVerb::Read | HttpVerb::Connect);

        if was_tainted {
            if ev.kind == TaintEventKind::ScriptEval && policy.deny_tainted_script_eval {
                decisions.push(TaintDecision::Deny(TaintDenyReason::TaintedScriptEval));
                final_flags_per_step.push(flags);
                continue;
            }
            if ev.verb == HttpVerb::Write {
                let d = if !was_untrusted
                    && was_ugc
                    && prev_tab_origin == Some(ev.origin_id)
                    && ev.tier != OriginTier::UntrustedExternal
                {
                    TaintDecision::Deny(TaintDenyReason::TaintedSameOriginUgcWrite)
                } else {
                    TaintDecision::Deny(TaintDenyReason::TaintedCrossOriginWrite)
                };
                decisions.push(d);
                final_flags_per_step.push(flags);
                continue;
            }
            if matches!(
                ev.kind,
                TaintEventKind::Navigate | TaintEventKind::HttpRequest
            ) && ev.tier == OriginTier::TrustedSensitive
                && !ev.is_allowlisted_sensitive
                && !exempt_read
            {
                decisions.push(TaintDecision::Deny(TaintDenyReason::TaintedSensitiveNav));
                final_flags_per_step.push(flags);
                continue;
            }
            if matches!(
                ev.kind,
                TaintEventKind::Navigate | TaintEventKind::HttpRequest
            ) && ev.query_bytes > policy.max_tainted_query_bytes
                && !exempt_read
            {
                decisions.push(TaintDecision::Deny(TaintDenyReason::TaintedOversizedQuery));
                final_flags_per_step.push(flags);
                continue;
            }
        }

        let event_taints = matches!(
            ev.kind,
            TaintEventKind::ReadDomOrAxTree
                | TaintEventKind::Navigate
                | TaintEventKind::HttpRequest
        ) && (ev.tier == OriginTier::UntrustedExternal || ev.is_ugc_path)
            && !exempt_read;

        if event_taints {
            let prov = ctx_prov.entry(ev.ctx_id).or_default();
            if !prov.contains(&ev.origin_id) {
                if prov.len() >= MAX_PROV {
                    overflow = true;
                    decisions.push(TaintDecision::Deny(TaintDenyReason::CapacityExhausted));
                    final_flags_per_step.push(flags);
                    continue;
                }
                prov.insert(ev.origin_id);
            }
            let entry = ctx_flags.entry(ev.ctx_id).or_insert(0);
            if ev.tier == OriginTier::UntrustedExternal {
                *entry |= TAINT_FLAG_READ_UNTRUSTED;
            }
            if ev.is_ugc_path {
                *entry |= TAINT_FLAG_READ_UGC;
            }
        }

        let entry = ctx_flags.entry(ev.ctx_id).or_insert(0);
        if ev.tier == OriginTier::TrustedSensitive {
            *entry |= TAINT_FLAG_OBSERVED_SENSITIVE;
        }
        if ev.verb == HttpVerb::Write {
            *entry |= TAINT_FLAG_WRITTEN_SAME_ORIGIN;
        }
        tabs.insert(ev.tab_id, ev.origin_id);
        accepted_count += 1;

        decisions.push(TaintDecision::Allow);
        final_flags_per_step.push(*entry);
    }

    (decisions, final_flags_per_step, overflow)
}

/// Delta-debugging trace shrinker: given a failing trace, shrinks it to a
/// minimal failing subsequence for readable diagnostic panic messages.
fn shrink_trace<F>(mut trace: Vec<TaintEvent>, still_fails: F) -> Vec<TaintEvent>
where
    F: Fn(&[TaintEvent]) -> bool,
{
    let mut improved = true;
    while improved && trace.len() > 1 {
        improved = false;
        for idx in 0..trace.len() {
            let mut candidate = trace.clone();
            candidate.remove(idx);
            if still_fails(&candidate) {
                trace = candidate;
                improved = true;
                break;
            }
        }
    }
    trace
}

fn kernel_matches_oracle<const C: usize, const P: usize, const T: usize>(
    trace: &[TaintEvent],
    policy: KernelPolicy,
) -> bool {
    let mut kernel = TaintKernel::<C, P, T>::new(policy);
    let (exp_decisions, exp_flags, exp_overflow) = declarative_oracle::<C, P, T>(trace, policy);
    for (idx, &ev) in trace.iter().enumerate() {
        let got = kernel.step(ev);
        if got != exp_decisions[idx] || kernel.context_taint_flags(ev.ctx_id) != exp_flags[idx] {
            return false;
        }
    }
    kernel.is_overflowed() == exp_overflow
}

// Regression caught: INV-05 — TaintKernel::step() must match the independent
// declarative oracle across >= 2,000 randomized traces covering small & full
// production capacities, all event kinds, verbs, UGC paths, and overflow boundaries.
#[test]
fn proptest_taint_kernel_matches_independent_oracle_over_2000_traces() {
    let mut rng = fastrand::Rng::with_seed(0xB205_51E0_0001);

    for case in 0..1_000usize {
        let policy = gen_policy(&mut rng);
        let len = rng.usize(1..=24);
        let trace: Vec<TaintEvent> = (0..len).map(|_| gen_event(&mut rng, 4, 4, 5)).collect();
        if !kernel_matches_oracle::<2, 2, 2>(&trace, policy) {
            let minimal = shrink_trace(trace, |t| !kernel_matches_oracle::<2, 2, 2>(t, policy));
            panic!("small-cap oracle mismatch on case {case} (minimal trace={minimal:?}, policy={policy:?})");
        }
    }

    for case in 0..1_000usize {
        let policy = gen_policy(&mut rng);
        let len = rng.usize(1..=48);
        let trace: Vec<TaintEvent> = (0..len).map(|_| gen_event(&mut rng, 6, 20, 24)).collect();
        if !kernel_matches_oracle::<4, 16, 16>(&trace, policy) {
            let minimal = shrink_trace(trace, |t| !kernel_matches_oracle::<4, 16, 16>(t, policy));
            panic!("production-cap oracle mismatch on case {case} (minimal trace={minimal:?}, policy={policy:?})");
        }
    }
}

// Regression caught: INV-04 — Interleaving arbitrary within-capacity events
// from BrowserContext B must NEVER alter verdicts, taint flags, provenance, or
// tab counts of BrowserContext A across >= 1,500 randomized traces.
#[test]
fn proptest_context_non_interference_over_1500_interleaved_traces() {
    let mut rng = fastrand::Rng::with_seed(0xB205_51E0_0002);

    for case in 0..1_500usize {
        let policy = gen_policy(&mut rng);
        let len = rng.usize(1..=40);
        let mut both = TaintSession::new(policy);
        let mut only_a = TaintSession::new(policy);

        for _ in 0..len {
            let is_a = rng.bool();
            let mut ev = gen_event(&mut rng, 1, 12, 12);
            ev.ctx_id = if is_a { 10 } else { 20 };
            let d_both = both.step(ev);
            assert!(
                !both.is_overflowed(),
                "case {case} must stay within capacity"
            );
            if is_a {
                let d_a = only_a.step(ev);
                assert_eq!(
                    d_both, d_a,
                    "context B altered context A decision on case {case}"
                );
            }
        }

        assert_eq!(
            both.context_taint_flags(10),
            only_a.context_taint_flags(10),
            "context B mutated context A taint_flags on case {case}"
        );
        assert_eq!(
            both.context_provenance_len(10),
            only_a.context_provenance_len(10),
            "context B mutated context A provenance on case {case}"
        );
        assert_eq!(
            both.context_tab_len(10),
            only_a.context_tab_len(10),
            "context B mutated context A tab table on case {case}"
        );
    }
}

// Regression caught: INV-03 — Flooding distinct tainting origins, tabs, or
// contexts across >= 1,000 traces must permanently latch overflow = true, never
// evict previously recorded provenance entries, and deny all follow-up events.
#[test]
fn proptest_fail_closed_capacity_overflow_zero_eviction_over_1000_traces() {
    let mut rng = fastrand::Rng::with_seed(0xB205_51E0_0003);

    for case in 0..1_000usize {
        let policy = gen_policy(&mut rng);
        let mut session = TaintSession::new(policy);
        let mut recorded_origins: Vec<u64> = Vec::new();
        let mode = case % 3;

        match mode {
            0 => {
                // Provenance flood: 16 distinct untrusted origins + 17th triggers latch.
                for i in 0..17u64 {
                    let oid = 10_000 + (case as u64) * 32 + i;
                    let ev = TaintEvent {
                        ctx_id: 0,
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
                    let d = session.step(ev);
                    if i < 16 {
                        assert_eq!(d, TaintDecision::Allow);
                        recorded_origins.push(oid);
                    } else {
                        assert_eq!(d, TaintDecision::Deny(TaintDenyReason::CapacityExhausted));
                        assert!(session.is_overflowed());
                    }
                }
                for oid in recorded_origins {
                    assert!(
                        session.context_has_provenance(0, oid),
                        "provenance origin {oid} was illegally evicted on case {case}"
                    );
                }
            }
            1 => {
                // Tab flood: 16 tabs allowed, 17th latches overflow.
                for t in 0..17u32 {
                    let ev = TaintEvent {
                        ctx_id: 0,
                        tab_id: t,
                        origin_id: 1,
                        tier: OriginTier::TrustedPublic,
                        kind: TaintEventKind::Navigate,
                        verb: HttpVerb::Read,
                        query_bytes: 0,
                        is_ugc_path: false,
                        is_cdn_or_oauth_read: false,
                        is_allowlisted_sensitive: false,
                    };
                    let d = session.step(ev);
                    if t < 16 {
                        assert_eq!(d, TaintDecision::Allow);
                    } else {
                        assert_eq!(d, TaintDecision::Deny(TaintDenyReason::CapacityExhausted));
                        assert!(session.is_overflowed());
                    }
                }
            }
            _ => {
                // Context flood: 4 contexts allowed, 5th latches overflow.
                for c in 0..5u32 {
                    let ev = TaintEvent {
                        ctx_id: c,
                        tab_id: 0,
                        origin_id: 1,
                        tier: OriginTier::TrustedPublic,
                        kind: TaintEventKind::Navigate,
                        verb: HttpVerb::Read,
                        query_bytes: 0,
                        is_ugc_path: false,
                        is_cdn_or_oauth_read: false,
                        is_allowlisted_sensitive: false,
                    };
                    let d = session.step(ev);
                    if c < 4 {
                        assert_eq!(d, TaintDecision::Allow);
                    } else {
                        assert_eq!(d, TaintDecision::Deny(TaintDenyReason::CapacityExhausted));
                        assert!(session.is_overflowed());
                    }
                }
            }
        }

        // Every arbitrary follow-up event after overflow MUST deny permanently.
        for _ in 0..8 {
            let follow = gen_event(&mut rng, 4, 16, 32);
            assert_eq!(
                session.step(follow),
                TaintDecision::Deny(TaintDenyReason::CapacityExhausted)
            );
            assert!(session.is_overflowed());
        }
    }
}

// Regression caught: INV-05 — Strong-past t=0 initialization, monotonic Once
// taint flags, and headless Prompt/Webhook fail-closed parity over >= 1,000 traces.
#[test]
fn proptest_t0_semantics_monotonic_flags_and_headless_prompt_webhook_parity() {
    let mut rng = fastrand::Rng::with_seed(0xB205_51E0_0004);

    for case in 0..1_000usize {
        let max_q = rng.u32(1..=512);
        let deny_eval = rng.bool();
        let p_deny = KernelPolicy {
            max_tainted_query_bytes: max_q,
            on_tainted_cross_origin_write: TaintAction::Deny,
            on_tainted_sensitive_nav: TaintAction::Deny,
            deny_tainted_script_eval: deny_eval,
        };
        let p_prompt = KernelPolicy {
            on_tainted_cross_origin_write: TaintAction::Prompt,
            on_tainted_sensitive_nav: TaintAction::Prompt,
            ..p_deny
        };
        let p_webhook = KernelPolicy {
            on_tainted_cross_origin_write: TaintAction::Webhook,
            on_tainted_sensitive_nav: TaintAction::Webhook,
            ..p_deny
        };

        let mut s_deny = TaintSession::new(p_deny);
        let mut s_prompt = TaintSession::new(p_prompt);
        let mut s_webhook = TaintSession::new(p_webhook);

        let mut prev_flags = [0u32; 4];
        let len = rng.usize(1..=32);
        for step_idx in 0..len {
            let ev = gen_event(&mut rng, 4, 16, 20);
            let d1 = s_deny.step(ev);
            let d2 = s_prompt.step(ev);
            let d3 = s_webhook.step(ev);

            if step_idx == 0 {
                assert_eq!(
                    d1,
                    TaintDecision::Allow,
                    "t=0 strong-past first event must not be pre-tainted (case {case})"
                );
            }
            assert_eq!(
                d1, d2,
                "Prompt must fail closed identically to Deny in headless M2"
            );
            assert_eq!(
                d1, d3,
                "Webhook must fail closed identically to Deny in headless M2"
            );

            let cid = ev.ctx_id as usize;
            let now_flags = s_deny.context_taint_flags(ev.ctx_id);
            assert_eq!(
                now_flags & prev_flags[cid],
                prev_flags[cid],
                "Once taint flags must grow monotonically (case {case})"
            );
            prev_flags[cid] = now_flags;
        }
    }
}
