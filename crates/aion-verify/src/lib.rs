// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//! `aion-verify`: Shadow `rustc`, two-stage `ESBMC`, Tier-2 fuzz fallback & oracle checker (v0.2).

pub mod bounds;
mod esbmc;
mod fuzz;
mod shadow_rustc;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use aion_ir::{AionDiagnostic, Expr, FnNode, TopNode, compute_node_hashes};
use serde::{Deserialize, Serialize};

pub use bounds::has_proved_static_slice_bounds;
pub use esbmc::verify_esbmc_node;
pub use fuzz::verify_tier2_fuzz_node;
pub use shadow_rustc::verify_shadow_rustc;

pub const VERIFIER_VERSION: &str = "aion-verify-0.2.1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum VerificationTier {
    Tier2FuzzSanitized = 0,
    Tier1SmtProved = 1,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeReceipt {
    pub node_id: String,
    pub cache_key: String,
    pub self_tier: VerificationTier,
    pub tier_ceil: VerificationTier,
    #[serde(default)]
    pub bounds_proved: bool,
    pub backend: String,
    pub elapsed_ms: u64,
    pub notes: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModuleVerifyReport {
    pub passed: bool,
    pub receipts: Vec<NodeReceipt>,
    pub diagnostics: Vec<AionDiagnostic>,
}

#[derive(Debug, Clone)]
pub struct VerifyConfig {
    pub work_dir: PathBuf,
    pub cache_dir: Option<PathBuf>,
    pub esbmc_timeout_ms: u64,
    pub fuzz_runs: u32,
    pub run_fuzz_fallback: bool,
    pub run_shadow_rustc: bool,
    pub run_esbmc: bool,
}

impl Default for VerifyConfig {
    fn default() -> Self {
        Self {
            work_dir: PathBuf::from("/opt/aion-build/verify"),
            cache_dir: Some(PathBuf::from("/opt/aion-build/verify_cache")),
            esbmc_timeout_ms: 300,
            fuzz_runs: 100_000,
            run_fuzz_fallback: true,
            run_shadow_rustc: true,
            run_esbmc: true,
        }
    }
}

/// Compute `BLAKE3("aion-verify-v2:" || contract_hash || body_hash || VERIFIER_VERSION)`.
pub(crate) fn compute_cache_key(node: &TopNode) -> String {
    let hashes = compute_node_hashes(node);
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"aion-verify-v2:");
    hasher.update(hashes.contract_hash.as_bytes());
    hasher.update(hashes.body_hash.as_bytes());
    hasher.update(VERIFIER_VERSION.as_bytes());
    let digest = hasher.finalize();
    bytes_to_hex(digest.as_bytes())
}

fn bytes_to_hex(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Verify an entire Aion module across shadow `rustc`, `ESBMC`, and Tier-2 ASan/UBSan fuzzing.
pub fn verify_module(nodes: &[TopNode], cfg: &VerifyConfig) -> ModuleVerifyReport {
    let mut diagnostics = Vec::new();
    let mut receipts = Vec::with_capacity(nodes.len());
    let mut passed = true;

    if let Err(e) = fs::create_dir_all(&cfg.work_dir) {
        diagnostics.push(make_diag(
            "VERIFY_WORKDIR_ERROR",
            "module",
            -1,
            serde_json::json!({ "err": e.to_string() }),
            "ensure_verify_work_dir_writable",
        ));
        return ModuleVerifyReport {
            passed: false,
            receipts,
            diagnostics,
        };
    }

    if cfg.run_shadow_rustc {
        if let Err(shadow_diags) = verify_shadow_rustc(nodes, cfg) {
            diagnostics.extend(shadow_diags);
            for node in nodes {
                let cache_key = compute_cache_key(node);
                let (self_tier, backend, notes) = match node {
                    TopNode::Fn(_) => (
                        VerificationTier::Tier2FuzzSanitized,
                        "skipped_shadow_failed".to_owned(),
                        "shadow_rustc_failed".to_owned(),
                    ),
                    TopNode::ExternCpp(_) => (
                        VerificationTier::Tier2FuzzSanitized,
                        "skipped_non_fn".to_owned(),
                        "extern_cpp_unverified_boundary".to_owned(),
                    ),
                    TopNode::Struct(_) | TopNode::Enum(_) => (
                        VerificationTier::Tier1SmtProved,
                        "skipped_non_fn".to_owned(),
                        "type_decl".to_owned(),
                    ),
                };
                receipts.push(NodeReceipt {
                    node_id: node.id().to_owned(),
                    cache_key,
                    self_tier,
                    tier_ceil: VerificationTier::Tier2FuzzSanitized,
                    bounds_proved: false,
                    backend,
                    elapsed_ms: 0,
                    notes,
                });
            }
            return ModuleVerifyReport {
                passed: false,
                receipts,
                diagnostics,
            };
        }
    }

    let use_cache = cfg.run_esbmc || cfg.run_fuzz_fallback;

    for node in nodes {
        let cache_key = compute_cache_key(node);
        match node {
            TopNode::Struct(_) | TopNode::Enum(_) => {
                receipts.push(NodeReceipt {
                    node_id: node.id().to_owned(),
                    cache_key,
                    self_tier: VerificationTier::Tier1SmtProved,
                    tier_ceil: VerificationTier::Tier1SmtProved,
                    bounds_proved: false,
                    backend: "skipped_non_fn".to_owned(),
                    elapsed_ms: 0,
                    notes: "type_decl".to_owned(),
                });
            }
            TopNode::ExternCpp(_) => {
                receipts.push(NodeReceipt {
                    node_id: node.id().to_owned(),
                    cache_key,
                    self_tier: VerificationTier::Tier2FuzzSanitized,
                    tier_ceil: VerificationTier::Tier2FuzzSanitized,
                    bounds_proved: false,
                    backend: "skipped_non_fn".to_owned(),
                    elapsed_ms: 0,
                    notes: "extern_cpp_unverified_boundary".to_owned(),
                });
            }
            TopNode::Fn(fn_node) => {
                if use_cache {
                    if let Some(cache_dir) = &cfg.cache_dir {
                        if let Some(mut cached) = load_cached_receipt(cache_dir, &cache_key, &fn_node.id)
                        {
                            if !cached.notes.starts_with("cache_hit:") {
                                cached.notes = if cached.notes.is_empty() {
                                    "cache_hit".to_owned()
                                } else {
                                    format!("cache_hit:{}", cached.notes)
                                };
                            }
                            cached.elapsed_ms = 0;
                            receipts.push(cached);
                            continue;
                        }
                    }
                }

                let start = Instant::now();
                let prev_passed = passed;
                let receipt = verify_single_fn(fn_node, nodes, cfg, &cache_key, &mut diagnostics, &mut passed);
                let elapsed_ms = start.elapsed().as_millis() as u64;
                let receipt = NodeReceipt {
                    elapsed_ms,
                    ..receipt
                };

                if use_cache && passed == prev_passed && receipt.backend != "skipped_disabled" {
                    if let Some(cache_dir) = &cfg.cache_dir {
                        let _ = store_cached_receipt(cache_dir, &receipt);
                    }
                }

                receipts.push(receipt);
            }
        }
    }

    // Compute transitive tier_ceil over static Call edges (cycles => Tier2FuzzSanitized).
    let mut self_tiers = BTreeMap::new();
    for r in &receipts {
        self_tiers.insert(r.node_id.clone(), r.self_tier);
    }
    let mut callees = Vec::new();
    for node in nodes {
        if let TopNode::Fn(fn_node) = node {
            let mut list = Vec::new();
            collect_callees(&fn_node.body, &mut list);
            list.sort();
            list.dedup();
            callees.push((fn_node.id.clone(), list));
        }
    }
    let callees: BTreeMap<String, Vec<String>> = callees.into_iter().collect();
    let tier_ceils = compute_tier_ceil_map(&self_tiers, &callees);
    for r in &mut receipts {
        if let Some(&ceil) = tier_ceils.get(&r.node_id) {
            r.tier_ceil = ceil;
        }
    }

    ModuleVerifyReport {
        passed,
        receipts,
        diagnostics,
    }
}

fn verify_single_fn(
    fn_node: &FnNode,
    all_nodes: &[TopNode],
    cfg: &VerifyConfig,
    cache_key: &str,
    diagnostics: &mut Vec<AionDiagnostic>,
    passed: &mut bool,
) -> NodeReceipt {
    let mut fallback_reason: Option<&'static str> = None;
    let bounds_proved = bounds::has_proved_static_slice_bounds(fn_node);
    let static_bounds_note = if bounds_proved {
        ";static_bounds_proved"
    } else {
        ""
    };

    if cfg.run_esbmc {
        match verify_esbmc_node(fn_node, all_nodes, cfg) {
            Ok(VerificationTier::Tier1SmtProved) => {
                return NodeReceipt {
                    node_id: fn_node.id.clone(),
                    cache_key: cache_key.to_owned(),
                    self_tier: VerificationTier::Tier1SmtProved,
                    tier_ceil: VerificationTier::Tier1SmtProved,
                    bounds_proved,
                    backend: "esbmc".to_owned(),
                    elapsed_ms: 0,
                    notes: format!("proved{static_bounds_note}"),
                };
            }
            Ok(VerificationTier::Tier2FuzzSanitized) => {
                fallback_reason = Some("esbmc_returned_tier2");
            }
            Err(Some(diag)) => {
                *passed = false;
                diagnostics.push(diag);
                return NodeReceipt {
                    node_id: fn_node.id.clone(),
                    cache_key: cache_key.to_owned(),
                    self_tier: VerificationTier::Tier2FuzzSanitized,
                    tier_ceil: VerificationTier::Tier2FuzzSanitized,
                    bounds_proved: false,
                    backend: "esbmc".to_owned(),
                    elapsed_ms: 0,
                    notes: "verification_failed".to_owned(),
                };
            }
            Err(None) => {
                fallback_reason = Some("esbmc_fallback");
            }
        }
    }

    if cfg.run_fuzz_fallback {
        if !fuzz::can_fuzz_signature(fn_node, all_nodes) {
            return NodeReceipt {
                node_id: fn_node.id.clone(),
                cache_key: cache_key.to_owned(),
                self_tier: VerificationTier::Tier2FuzzSanitized,
                tier_ceil: VerificationTier::Tier2FuzzSanitized,
                bounds_proved,
                backend: "fuzz_asan".to_owned(),
                elapsed_ms: 0,
                notes: format!("skipped_unsupported_fuzz_sig{static_bounds_note}"),
            };
        }
        match verify_tier2_fuzz_node(fn_node, all_nodes, cfg) {
            Ok(()) => {
                let notes = match fallback_reason {
                    Some(reason) => {
                        format!("{reason}:fuzz_passed_{}{static_bounds_note}", cfg.fuzz_runs)
                    }
                    None => format!("fuzz_passed_{}{static_bounds_note}", cfg.fuzz_runs),
                };
                return NodeReceipt {
                    node_id: fn_node.id.clone(),
                    cache_key: cache_key.to_owned(),
                    self_tier: VerificationTier::Tier2FuzzSanitized,
                    tier_ceil: VerificationTier::Tier2FuzzSanitized,
                    bounds_proved,
                    backend: "fuzz_asan".to_owned(),
                    elapsed_ms: 0,
                    notes,
                };
            }
            Err(diag) => {
                *passed = false;
                diagnostics.push(diag);
                return NodeReceipt {
                    node_id: fn_node.id.clone(),
                    cache_key: cache_key.to_owned(),
                    self_tier: VerificationTier::Tier2FuzzSanitized,
                    tier_ceil: VerificationTier::Tier2FuzzSanitized,
                    bounds_proved: false,
                    backend: "fuzz_asan".to_owned(),
                    elapsed_ms: 0,
                    notes: "fuzz_failed".to_owned(),
                };
            }
        }
    }

    NodeReceipt {
        node_id: fn_node.id.clone(),
        cache_key: cache_key.to_owned(),
        self_tier: VerificationTier::Tier2FuzzSanitized,
        tier_ceil: VerificationTier::Tier2FuzzSanitized,
        bounds_proved,
        backend: "skipped_disabled".to_owned(),
        elapsed_ms: 0,
        notes: format!(
            "{}{static_bounds_note}",
            fallback_reason.unwrap_or("verifiers_disabled")
        ),
    }
}

/// Compute transitive `tier_ceil = min(self_tier, min(callee.tier_ceil))` across static `Call`
/// edges. Any node participating in (or reaching) a call cycle, or calling an unknown callee,
/// is conservatively downgraded to `VerificationTier::Tier2FuzzSanitized`.
pub(crate) fn compute_tier_ceil_map(
    self_tiers: &BTreeMap<String, VerificationTier>,
    callees: &BTreeMap<String, Vec<String>>,
) -> BTreeMap<String, VerificationTier> {
    let mut nodes: Vec<String> = self_tiers.keys().cloned().collect();
    nodes.sort();

    // Tarjan's SCC algorithm to identify all nodes in cycles (scc.len() > 1 or self-loop).
    let mut index: usize = 0;
    let mut indices: BTreeMap<String, usize> = BTreeMap::new();
    let mut lowlinks: BTreeMap<String, usize> = BTreeMap::new();
    let mut on_stack: BTreeSet<String> = BTreeSet::new();
    let mut stack: Vec<String> = Vec::new();
    let mut in_cycle: BTreeSet<String> = BTreeSet::new();

    #[allow(clippy::too_many_arguments)]
    fn strongconnect(
        v: &str,
        callees: &BTreeMap<String, Vec<String>>,
        self_tiers: &BTreeMap<String, VerificationTier>,
        index: &mut usize,
        indices: &mut BTreeMap<String, usize>,
        lowlinks: &mut BTreeMap<String, usize>,
        on_stack: &mut BTreeSet<String>,
        stack: &mut Vec<String>,
        in_cycle: &mut BTreeSet<String>,
    ) {
        let v_idx = *index;
        *index += 1;
        indices.insert(v.to_owned(), v_idx);
        lowlinks.insert(v.to_owned(), v_idx);
        stack.push(v.to_owned());
        on_stack.insert(v.to_owned());

        if let Some(adj) = callees.get(v) {
            for w in adj {
                if !self_tiers.contains_key(w) {
                    continue;
                }
                if w == v {
                    in_cycle.insert(v.to_owned());
                }
                if !indices.contains_key(w) {
                    strongconnect(
                        w,
                        callees,
                        self_tiers,
                        index,
                        indices,
                        lowlinks,
                        on_stack,
                        stack,
                        in_cycle,
                    );
                    let low_w = *lowlinks.get(w).unwrap_or(&v_idx);
                    let low_v = *lowlinks.get(v).unwrap_or(&v_idx);
                    if low_w < low_v {
                        lowlinks.insert(v.to_owned(), low_w);
                    }
                } else if on_stack.contains(w) {
                    let idx_w = *indices.get(w).unwrap_or(&v_idx);
                    let low_v = *lowlinks.get(v).unwrap_or(&v_idx);
                    if idx_w < low_v {
                        lowlinks.insert(v.to_owned(), idx_w);
                    }
                }
            }
        }

        if lowlinks.get(v) == indices.get(v) {
            let mut component = Vec::new();
            while let Some(w) = stack.pop() {
                on_stack.remove(&w);
                let done = w == v;
                component.push(w);
                if done {
                    break;
                }
            }
            if component.len() > 1 {
                for member in component {
                    in_cycle.insert(member);
                }
            }
        }
    }

    for n in &nodes {
        if !indices.contains_key(n) {
            strongconnect(
                n,
                callees,
                self_tiers,
                &mut index,
                &mut indices,
                &mut lowlinks,
                &mut on_stack,
                &mut stack,
                &mut in_cycle,
            );
        }
    }

    let mut result = BTreeMap::new();
    for start in &nodes {
        let mut ceil = *self_tiers
            .get(start)
            .unwrap_or(&VerificationTier::Tier2FuzzSanitized);
        if ceil == VerificationTier::Tier2FuzzSanitized || in_cycle.contains(start) {
            result.insert(start.clone(), VerificationTier::Tier2FuzzSanitized);
            continue;
        }

        let mut visited = BTreeSet::new();
        let mut work = vec![start.clone()];
        visited.insert(start.clone());

        while let Some(cur) = work.pop() {
            let Some(adj) = callees.get(&cur) else {
                continue;
            };
            for next in adj {
                let Some(&next_tier) = self_tiers.get(next) else {
                    ceil = VerificationTier::Tier2FuzzSanitized;
                    break;
                };
                if in_cycle.contains(next) || next_tier == VerificationTier::Tier2FuzzSanitized {
                    ceil = VerificationTier::Tier2FuzzSanitized;
                    break;
                }
                if visited.insert(next.clone()) {
                    work.push(next.clone());
                }
            }
            if ceil == VerificationTier::Tier2FuzzSanitized {
                break;
            }
        }
        result.insert(start.clone(), ceil);
    }

    result
}

fn load_cached_receipt(cache_dir: &Path, cache_key: &str, node_id: &str) -> Option<NodeReceipt> {
    let path = cache_dir.join(format!("{cache_key}.json"));
    let text = fs::read_to_string(path).ok()?;
    let receipt: NodeReceipt = serde_json::from_str(&text).ok()?;
    if receipt.cache_key == cache_key && receipt.node_id == node_id {
        Some(receipt)
    } else {
        None
    }
}

fn store_cached_receipt(cache_dir: &Path, receipt: &NodeReceipt) -> Result<(), String> {
    fs::create_dir_all(cache_dir)
        .map_err(|e| format!("failed to create cache_dir {}: {e}", cache_dir.display()))?;
    let final_path = cache_dir.join(format!("{}.json", receipt.cache_key));
    let tmp_path = cache_dir.join(format!(".{}.{}.tmp", receipt.cache_key, std::process::id()));
    let json = serde_json::to_string_pretty(receipt)
        .map_err(|e| format!("failed to serialize receipt: {e}"))?;
    fs::write(&tmp_path, json)
        .map_err(|e| format!("failed to write temp receipt {}: {e}", tmp_path.display()))?;
    if let Err(e) = fs::rename(&tmp_path, &final_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "failed to rename receipt {} -> {}: {e}",
            tmp_path.display(),
            final_path.display()
        ));
    }
    Ok(())
}

pub(crate) fn collect_callees(expr: &Expr, out: &mut Vec<String>) {
    match expr {
        Expr::Unit | Expr::Ref(_) | Expr::Lit(_) | Expr::ByteLit(_) | Expr::Break | Expr::Continue | Expr::Unreachable => {}
        Expr::ArrayLit { elems, .. } => {
            for e in elems {
                collect_callees(e, out);
            }
        }
        Expr::Call { callee, args, .. } => {
            out.push(callee.clone());
            for a in args {
                collect_callees(a, out);
            }
        }
        Expr::SliceView { base, offset, len, .. } => {
            collect_callees(base, out);
            collect_callees(offset, out);
            collect_callees(len, out);
        }
        Expr::ScalarAlu { args, .. } | Expr::SimdLaneOp { args, .. } => {
            for a in args {
                collect_callees(a, out);
            }
        }
        Expr::If { cond, then_branch, else_branch } => {
            collect_callees(cond, out);
            collect_callees(then_branch, out);
            if let Some(eb) = else_branch {
                collect_callees(eb, out);
            }
        }
        Expr::Let { val, body, .. } => {
            collect_callees(val, out);
            collect_callees(body, out);
        }
        Expr::Return(inner) | Expr::Assert(inner) => {
            collect_callees(inner, out);
        }
        Expr::Seq { stmts, tail } => {
            for s in stmts {
                collect_callees(s, out);
            }
            if let Some(t) = tail {
                collect_callees(t, out);
            }
        }
        Expr::StructLit { fields, .. } => {
            for (_, v) in fields {
                collect_callees(v, out);
            }
        }
        Expr::Field { base, .. } => {
            collect_callees(base, out);
        }
        Expr::EnumLit { payload, .. } => {
            if let Some(p) = payload {
                collect_callees(p, out);
            }
        }
        Expr::Match { scrutinee, arms } => {
            collect_callees(scrutinee, out);
            for arm in arms {
                collect_callees(&arm.body, out);
            }
        }
        Expr::IndexGet { base, index, .. } => {
            collect_callees(base, out);
            collect_callees(index, out);
        }
        Expr::SetMut { index, val, body, .. } => {
            if let Some(idx) = index {
                collect_callees(idx, out);
            }
            collect_callees(val, out);
            collect_callees(body, out);
        }
        Expr::ForRange {
            start,
            end,
            step,
            invariant,
            decreases,
            body,
            ..
        } => {
            collect_callees(start, out);
            collect_callees(end, out);
            if let Some(s) = step {
                collect_callees(s, out);
            }
            if let Some(inv) = invariant {
                collect_callees(inv, out);
            }
            if let Some(dec) = decreases {
                collect_callees(dec, out);
            }
            collect_callees(body, out);
        }
        Expr::While {
            invariant,
            decreases,
            cond,
            body,
            ..
        } => {
            if let Some(inv) = invariant {
                collect_callees(inv, out);
            }
            collect_callees(decreases, out);
            collect_callees(cond, out);
            collect_callees(body, out);
        }
    }
}

pub(crate) fn mangle_fn_id(id: &str) -> String {
    let mut out = String::with_capacity("aion_fn_".len() + id.len() + 4);
    out.push_str("aion_fn_");
    for ch in id.chars() {
        match ch {
            '.' => out.push_str("__"),
            'a'..='z' | 'A'..='Z' | '0'..='9' | '_' => out.push(ch),
            _ => out.push('_'),
        }
    }
    out
}

pub(crate) fn mangle_type_name(name: &str) -> String {
    let mut out = String::with_capacity("aion_ty_".len() + name.len() + 4);
    out.push_str("aion_ty_");
    for ch in name.chars() {
        match ch {
            '.' => out.push_str("__"),
            'a'..='z' | 'A'..='Z' | '0'..='9' | '_' => out.push(ch),
            _ => out.push('_'),
        }
    }
    out
}

pub(crate) fn sanitize_filename(id: &str) -> String {
    let mut out = String::with_capacity(id.len() + 4);
    for ch in id.chars() {
        match ch {
            '.' => out.push_str("__"),
            'a'..='z' | 'A'..='Z' | '0'..='9' | '_' | '-' => out.push(ch),
            _ => out.push('_'),
        }
    }
    if out.is_empty() {
        "node".to_owned()
    } else {
        out
    }
}

pub(crate) fn make_diag(
    error_code: &str,
    node_id: &str,
    violated_clause_idx: i32,
    minimal_counterexample_inputs: serde_json::Value,
    suggested_ast_repair_op: &str,
) -> AionDiagnostic {
    AionDiagnostic {
        error_code: error_code.to_owned(),
        node_id: node_id.to_owned(),
        violated_clause_idx,
        minimal_counterexample_inputs,
        suggested_ast_repair_op: suggested_ast_repair_op.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aion_ir::{
        EnumDecl, EnumVariant, LANG_EPOCH, MatchArm, Param, Pattern, Provenance, ScalarLit,
        StructDecl, Type,
    };

    fn prov() -> Provenance {
        Provenance {
            author: "human".to_owned(),
            epoch: LANG_EPOCH,
            tool: "test".to_owned(),
        }
    }

    fn safe_inc_fn() -> FnNode {
        FnNode {
            lang_epoch: LANG_EPOCH,
            id: "math.safe_inc".to_owned(),
            intent: "Increment bounded signed integer".to_owned(),
            provenance: prov(),
            effects: vec!["pure".to_owned()],
            fp: "strict".to_owned(),
            max_depth: None,
            inputs: vec![Param {
                name: "x".to_owned(),
                ty: Type::I32,
            }],
            output: Param {
                name: "out".to_owned(),
                ty: Type::I32,
            },
            requires: vec![Expr::ScalarAlu {
                op: "and".to_owned(),
                ty: Type::Bool,
                args: vec![
                    Expr::ScalarAlu {
                        op: "ge_s".to_owned(),
                        ty: Type::Bool,
                        args: vec![Expr::Ref("x".to_owned()), Expr::Lit(ScalarLit::I32(0))],
                        overflow: None,
                        rounding: None,
                    },
                    Expr::ScalarAlu {
                        op: "lt_s".to_owned(),
                        ty: Type::Bool,
                        args: vec![Expr::Ref("x".to_owned()), Expr::Lit(ScalarLit::I32(1000))],
                        overflow: None,
                        rounding: None,
                    },
                ],
                overflow: None,
                rounding: None,
            }],
            ensures: vec![Expr::ScalarAlu {
                op: "eq".to_owned(),
                ty: Type::Bool,
                args: vec![
                    Expr::Ref("out".to_owned()),
                    Expr::ScalarAlu {
                        op: "add".to_owned(),
                        ty: Type::I32,
                        args: vec![Expr::Ref("x".to_owned()), Expr::Lit(ScalarLit::I32(1))],
                        overflow: Some("trap".to_owned()),
                        rounding: None,
                    },
                ],
                overflow: None,
                rounding: None,
            }],
            scalar_oracle: None,
            body: Expr::ScalarAlu {
                op: "add".to_owned(),
                ty: Type::I32,
                args: vec![Expr::Ref("x".to_owned()), Expr::Lit(ScalarLit::I32(1))],
                overflow: Some("trap".to_owned()),
                rounding: None,
            },
        }
    }

    #[test]
    fn tier_ceil_linear_chain_and_tier2_contagion() {
        let mut self_tiers = BTreeMap::new();
        self_tiers.insert("a".to_owned(), VerificationTier::Tier1SmtProved);
        self_tiers.insert("b".to_owned(), VerificationTier::Tier1SmtProved);
        self_tiers.insert("c".to_owned(), VerificationTier::Tier2FuzzSanitized);
        self_tiers.insert("ok_top".to_owned(), VerificationTier::Tier1SmtProved);
        self_tiers.insert("ok_leaf".to_owned(), VerificationTier::Tier1SmtProved);

        let mut callees = BTreeMap::new();
        callees.insert("a".to_owned(), vec!["b".to_owned()]);
        callees.insert("b".to_owned(), vec!["c".to_owned()]);
        callees.insert("c".to_owned(), vec![]);
        callees.insert("ok_top".to_owned(), vec!["ok_leaf".to_owned()]);
        callees.insert("ok_leaf".to_owned(), vec![]);

        let ceils = compute_tier_ceil_map(&self_tiers, &callees);
        assert_eq!(ceils["a"], VerificationTier::Tier2FuzzSanitized);
        assert_eq!(ceils["b"], VerificationTier::Tier2FuzzSanitized);
        assert_eq!(ceils["c"], VerificationTier::Tier2FuzzSanitized);
        assert_eq!(ceils["ok_top"], VerificationTier::Tier1SmtProved);
        assert_eq!(ceils["ok_leaf"], VerificationTier::Tier1SmtProved);
    }

    #[test]
    fn tier_ceil_cycles_downgrade_conservatively() {
        let mut self_tiers = BTreeMap::new();
        self_tiers.insert("caller".to_owned(), VerificationTier::Tier1SmtProved);
        self_tiers.insert("cyc_a".to_owned(), VerificationTier::Tier1SmtProved);
        self_tiers.insert("cyc_b".to_owned(), VerificationTier::Tier1SmtProved);
        self_tiers.insert("self_rec".to_owned(), VerificationTier::Tier1SmtProved);
        self_tiers.insert("calls_unknown".to_owned(), VerificationTier::Tier1SmtProved);

        let mut callees = BTreeMap::new();
        callees.insert("caller".to_owned(), vec!["cyc_a".to_owned()]);
        callees.insert("cyc_a".to_owned(), vec!["cyc_b".to_owned()]);
        callees.insert("cyc_b".to_owned(), vec!["cyc_a".to_owned()]);
        callees.insert("self_rec".to_owned(), vec!["self_rec".to_owned()]);
        callees.insert("calls_unknown".to_owned(), vec!["missing.fn".to_owned()]);

        let ceils = compute_tier_ceil_map(&self_tiers, &callees);
        assert_eq!(ceils["caller"], VerificationTier::Tier2FuzzSanitized);
        assert_eq!(ceils["cyc_a"], VerificationTier::Tier2FuzzSanitized);
        assert_eq!(ceils["cyc_b"], VerificationTier::Tier2FuzzSanitized);
        assert_eq!(ceils["self_rec"], VerificationTier::Tier2FuzzSanitized);
        assert_eq!(ceils["calls_unknown"], VerificationTier::Tier2FuzzSanitized);
    }

    #[test]
    fn cache_key_deterministic_and_ignores_intent() {
        let f1 = safe_inc_fn();
        let mut f2 = f1.clone();
        f2.intent = "Completely different documentation".to_owned();
        let mut f3 = f1.clone();
        f3.body = Expr::Lit(ScalarLit::I32(42));
        let mut f4 = f1.clone();
        f4.requires.clear();

        let k1 = compute_cache_key(&TopNode::Fn(f1));
        let k2 = compute_cache_key(&TopNode::Fn(f2));
        let k3 = compute_cache_key(&TopNode::Fn(f3));
        let k4 = compute_cache_key(&TopNode::Fn(f4));

        assert_eq!(k1.len(), 64);
        assert_eq!(k1, k2);
        assert_ne!(k1, k3);
        assert_ne!(k1, k4);
    }

    #[test]
    fn esbmc_emits_contracts_inside_function_body() {
        let f = safe_inc_fn();
        let nodes = vec![TopNode::Fn(f.clone())];
        let c_src = esbmc::emit_esbmc_c(&f, &nodes).expect("emit_esbmc_c should succeed");

        let fn_pos = c_src
            .find("static int32_t aion_fn_math__safe_inc(")
            .expect("function def present");
        let open_brace = c_src[fn_pos..].find('{').expect("open brace") + fn_pos;
        let req_pos = c_src.find("__ESBMC_requires(").expect("requires present");
        let ens_pos = c_src.find("__ESBMC_ensures(").expect("ensures present");
        let assigns_pos = c_src.find("__ESBMC_assigns(").expect("assigns present");

        assert!(req_pos > open_brace, "__ESBMC_requires must be inside body");
        assert!(ens_pos > open_brace, "__ESBMC_ensures must be inside body");
        assert!(assigns_pos > open_brace, "__ESBMC_assigns must be inside body");
        assert!(c_src.contains("void __aion_harness_math__safe_inc(void)"));
        assert!(c_src.contains("nondet_int()"));
        assert!(c_src.contains("__ESBMC_assume("));
        assert!(c_src.contains("__ESBMC_assert("));
    }

    #[test]
    fn esbmc_rejects_slice_and_while_for_fallback() {
        let slice_fn = FnNode {
            lang_epoch: LANG_EPOCH,
            id: "vec.dot_f32".to_owned(),
            intent: "Dot product".to_owned(),
            provenance: prov(),
            effects: vec!["pure".to_owned()],
            fp: "strict".to_owned(),
            max_depth: None,
            inputs: vec![Param {
                name: "a".to_owned(),
                ty: Type::Slice {
                    elem: Box::new(Type::F32),
                },
            }],
            output: Param {
                name: "out".to_owned(),
                ty: Type::F32,
            },
            requires: vec![],
            ensures: vec![],
            scalar_oracle: None,
            body: Expr::Lit(ScalarLit::F32Bits(0)),
        };
        assert!(esbmc::emit_esbmc_c(&slice_fn, &[TopNode::Fn(slice_fn.clone())]).is_none());

        let while_fn = FnNode {
            lang_epoch: LANG_EPOCH,
            id: "loop.spin".to_owned(),
            intent: "Bounded while".to_owned(),
            provenance: prov(),
            effects: vec!["pure".to_owned()],
            fp: "strict".to_owned(),
            max_depth: None,
            inputs: vec![],
            output: Param {
                name: "out".to_owned(),
                ty: Type::U32,
            },
            requires: vec![],
            ensures: vec![],
            scalar_oracle: None,
            body: Expr::While {
                max_iters: 10,
                invariant: None,
                decreases: Box::new(Expr::Lit(ScalarLit::U32(0))),
                cond: Box::new(Expr::Lit(ScalarLit::Bool(false))),
                body: Box::new(Expr::Unit),
            },
        };
        assert!(esbmc::emit_esbmc_c(&while_fn, &[TopNode::Fn(while_fn.clone())]).is_none());
    }

    #[test]
    fn shadow_rustc_emits_all_wave2_constructs() {
        let nodes = vec![
            TopNode::Struct(StructDecl {
                lang_epoch: LANG_EPOCH,
                id: "geo.Point".to_owned(),
                intent: "2D point".to_owned(),
                provenance: prov(),
                effects: vec!["pure".to_owned()],
                align: 8,
                fields: vec![
                    Param {
                        name: "x".to_owned(),
                        ty: Type::F32,
                    },
                    Param {
                        name: "y".to_owned(),
                        ty: Type::F32,
                    },
                ],
            }),
            TopNode::Enum(EnumDecl {
                lang_epoch: LANG_EPOCH,
                id: "dsp.Mode".to_owned(),
                intent: "Mode enum".to_owned(),
                provenance: prov(),
                effects: vec!["pure".to_owned()],
                tag_type: Type::U8,
                exhaustive: true,
                variants: vec![
                    EnumVariant {
                        name: "Off".to_owned(),
                        tag: 0,
                        payload: None,
                    },
                    EnumVariant {
                        name: "Gain".to_owned(),
                        tag: 1,
                        payload: Some(Type::F32),
                    },
                ],
            }),
            TopNode::Fn(safe_inc_fn()),
            TopNode::Fn(FnNode {
                lang_epoch: LANG_EPOCH,
                id: "wave2.demo".to_owned(),
                intent: "Exercise Wave 2 expressions".to_owned(),
                provenance: prov(),
                effects: vec!["mem.arg_mut".to_owned()],
                fp: "strict".to_owned(),
                max_depth: Some(4),
                inputs: vec![Param {
                    name: "dst".to_owned(),
                    ty: Type::SliceMut {
                        elem: Box::new(Type::F32),
                    },
                }],
                output: Param {
                    name: "out".to_owned(),
                    ty: Type::F32,
                },
                requires: vec![],
                ensures: vec![],
                scalar_oracle: None,
                body: Expr::Seq {
                    stmts: vec![
                        Expr::ForRange {
                            var: "i".to_owned(),
                            ty: Type::U32,
                            start: Box::new(Expr::Lit(ScalarLit::U32(0))),
                            end: Box::new(Expr::Lit(ScalarLit::U32(4))),
                            step: None,
                            unroll: Some(2),
                            invariant: None,
                            decreases: None,
                            body: Box::new(Expr::SetMut {
                                target: "dst".to_owned(),
                                field: None,
                                index: Some(Box::new(Expr::Ref("i".to_owned()))),
                                val: Box::new(Expr::IndexGet {
                                    base: Box::new(Expr::Ref("dst".to_owned())),
                                    index: Box::new(Expr::Ref("i".to_owned())),
                                    elem_type: Type::F32,
                                }),
                                body: Box::new(Expr::Unit),
                            }),
                        },
                        Expr::Assert(Box::new(Expr::Lit(ScalarLit::Bool(true)))),
                    ],
                    tail: Some(Box::new(Expr::Match {
                        scrutinee: Box::new(Expr::EnumLit {
                            enum_id: "dsp.Mode".to_owned(),
                            variant: "Gain".to_owned(),
                            payload: Some(Box::new(Expr::Lit(ScalarLit::F32Bits(1.0f32.to_bits())))),
                        }),
                        arms: vec![
                            MatchArm {
                                pat: Pattern::Enum {
                                    enum_id: "dsp.Mode".to_owned(),
                                    variant: "Off".to_owned(),
                                    payload: None,
                                },
                                body: Expr::Lit(ScalarLit::F32Bits(0)),
                            },
                            MatchArm {
                                pat: Pattern::Enum {
                                    enum_id: "dsp.Mode".to_owned(),
                                    variant: "Gain".to_owned(),
                                    payload: Some(Box::new(Pattern::Bind("g".to_owned()))),
                                },
                                body: Expr::Ref("g".to_owned()),
                            },
                        ],
                    })),
                },
            }),
        ];

        let (rs, _spans) = shadow_rustc::emit_shadow_rust(&nodes);
        assert!(rs.contains("struct aion_ty_geo__Point"));
        assert!(rs.contains("enum aion_ty_dsp__Mode"));
        assert!(rs.contains("'__exit: {"));
        assert!(rs.contains("&&"));
        assert!(rs.contains("match "));
        assert!(rs.contains("for i in ("));
        assert!(rs.contains("assert!("));
        assert!(rs.contains("dst[(i) as usize] = "));
        assert!(!rs.contains("unsafe "));
        assert!(!rs.contains(" as bool"));
    }

    #[test]
    fn cache_roundtrip_atomic_write() {
        let dir = std::env::temp_dir().join(format!("aion_verify_cache_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let receipt = NodeReceipt {
            node_id: "math.safe_inc".to_owned(),
            cache_key: "deadbeef".to_owned(),
            self_tier: VerificationTier::Tier1SmtProved,
            tier_ceil: VerificationTier::Tier1SmtProved,
            bounds_proved: true,
            backend: "esbmc".to_owned(),
            elapsed_ms: 12,
            notes: "proved".to_owned(),
        };
        store_cached_receipt(&dir, &receipt).expect("store cached receipt");
        let loaded = load_cached_receipt(&dir, "deadbeef", "math.safe_inc").expect("load receipt");
        assert_eq!(loaded.node_id, receipt.node_id);
        assert_eq!(loaded.self_tier, VerificationTier::Tier1SmtProved);
        assert!(loaded.bounds_proved);
        assert!(load_cached_receipt(&dir, "deadbeef", "other.fn").is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn node_receipt_bounds_proved_defaults_false_for_legacy_json() {
        let legacy = r#"{
            "node_id": "math.legacy",
            "cache_key": "0123",
            "self_tier": "Tier1SmtProved",
            "tier_ceil": "Tier1SmtProved",
            "backend": "esbmc",
            "elapsed_ms": 1,
            "notes": "proved"
        }"#;
        let parsed: NodeReceipt = serde_json::from_str(legacy).expect("deserialize legacy receipt");
        assert!(!parsed.bounds_proved);
    }

    #[test]
    fn verify_module_sets_bounds_proved_for_fn_and_false_for_non_fn() {
        let work_dir =
            std::env::temp_dir().join(format!("aion_verify_bounds_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&work_dir);
        let cfg = VerifyConfig {
            work_dir: work_dir.clone(),
            cache_dir: None,
            esbmc_timeout_ms: 300,
            fuzz_runs: 100,
            run_fuzz_fallback: false,
            run_shadow_rustc: false,
            run_esbmc: false,
        };
        let ty_node = TopNode::Struct(StructDecl {
            lang_epoch: LANG_EPOCH,
            id: "geom.Empty".to_owned(),
            intent: "Empty struct".to_owned(),
            provenance: prov(),
            effects: vec!["pure".to_owned()],
            align: 4,
            fields: vec![],
        });
        let proved_fn = TopNode::Fn(FnNode {
            lang_epoch: LANG_EPOCH,
            id: "slice.first_ok".to_owned(),
            intent: "Proved slice read".to_owned(),
            provenance: prov(),
            effects: vec!["pure".to_owned()],
            fp: "strict".to_owned(),
            max_depth: None,
            inputs: vec![
                Param {
                    name: "s".to_owned(),
                    ty: Type::Slice {
                        elem: Box::new(Type::U32),
                    },
                },
                Param {
                    name: "i".to_owned(),
                    ty: Type::U32,
                },
            ],
            output: Param {
                name: "out".to_owned(),
                ty: Type::U32,
            },
            requires: vec![Expr::ScalarAlu {
                op: "lt_u".to_owned(),
                ty: Type::Bool,
                args: vec![
                    Expr::Ref("i".to_owned()),
                    Expr::Field {
                        base: Box::new(Expr::Ref("s".to_owned())),
                        name: "len".to_owned(),
                    },
                ],
                overflow: None,
                rounding: None,
            }],
            ensures: vec![],
            scalar_oracle: None,
            body: Expr::IndexGet {
                base: Box::new(Expr::Ref("s".to_owned())),
                index: Box::new(Expr::Ref("i".to_owned())),
                elem_type: Type::U32,
            },
        });
        let scalar_fn = TopNode::Fn(safe_inc_fn());
        let report = verify_module(&[ty_node, proved_fn, scalar_fn], &cfg);
        assert!(report.passed);
        assert_eq!(report.receipts.len(), 3);
        assert!(!report.receipts[0].bounds_proved);
        assert!(report.receipts[1].bounds_proved);
        assert!(!report.receipts[2].bounds_proved);
        let _ = fs::remove_dir_all(&work_dir);
    }

    #[test]
    fn esbmc_extract_counterexample_skips_noise_and_caps_json() {
        let output = "\
Parsing esbmc_safe_inc.c
Converting
Symex completed in: 0.002s (assignments: 4)
Caching time: 0.000s (removed 0 assertions)
Checking...
State 1 file esbmc_safe_inc.c line 30 column 5 function __aion_harness_math__safe_inc
  x=2147483647 (01111111 11111111 11111111 11111111)
  __aion_out=-2147483648 (10000000 00000000 00000000 00000000)
Violated property:
  file esbmc_safe_inc.c line 21 column 5 function aion_fn_math__safe_inc
  arithmetic overflow on add
  (int32_t)(x + 1)
VERIFICATION FAILED
";
        let cex = esbmc::extract_counterexample(output);
        let serialized = serde_json::to_string(&cex).expect("valid json");
        assert!(serialized.len() <= 250, "cex json len was {}", serialized.len());
        assert_eq!(cex["prop"], "arithmetic overflow on add");
        assert_eq!(cex["cex"], "x=2147483647");
        assert!(!serialized.contains("Symex completed"));
        assert!(!serialized.contains("Caching time"));
        assert!(!serialized.contains("Checking"));
        assert!(!serialized.contains("Parsing"));
    }

    #[test]
    fn esbmc_rejects_vec_and_simd_for_fallback() {
        let simd_fn = FnNode {
            lang_epoch: LANG_EPOCH,
            id: "simd.add16".to_owned(),
            intent: "Vector add".to_owned(),
            provenance: prov(),
            effects: vec!["pure".to_owned()],
            fp: "strict".to_owned(),
            max_depth: None,
            inputs: vec![Param {
                name: "x".to_owned(),
                ty: Type::F32,
            }],
            output: Param {
                name: "out".to_owned(),
                ty: Type::Vec {
                    elem: Box::new(Type::F32),
                    lanes: 16,
                },
            },
            requires: vec![],
            ensures: vec![],
            scalar_oracle: None,
            body: Expr::SimdLaneOp {
                op: "vsplat".to_owned(),
                elem_type: Type::F32,
                lanes: 16,
                args: vec![Expr::Ref("x".to_owned())],
                rounding: None,
                overflow: None,
            },
        };
        assert!(esbmc::emit_esbmc_c(&simd_fn, &[TopNode::Fn(simd_fn.clone())]).is_none());
    }

    #[test]
    fn fuzz_supports_f32_and_u32_slices_and_caps_runs() {
        let dot_fn = FnNode {
            lang_epoch: LANG_EPOCH,
            id: "vec.dot_f32".to_owned(),
            intent: "Dot product".to_owned(),
            provenance: prov(),
            effects: vec!["pure".to_owned()],
            fp: "strict".to_owned(),
            max_depth: None,
            inputs: vec![
                Param {
                    name: "a".to_owned(),
                    ty: Type::Slice {
                        elem: Box::new(Type::F32),
                    },
                },
                Param {
                    name: "b".to_owned(),
                    ty: Type::Slice {
                        elem: Box::new(Type::F32),
                    },
                },
                Param {
                    name: "n".to_owned(),
                    ty: Type::U32,
                },
            ],
            output: Param {
                name: "out".to_owned(),
                ty: Type::F32,
            },
            requires: vec![],
            ensures: vec![],
            scalar_oracle: None,
            body: Expr::Lit(ScalarLit::F32Bits(0)),
        };
        let nodes = vec![TopNode::Fn(dot_fn.clone())];
        assert!(fuzz::can_fuzz_signature(&dot_fn, &nodes));
        let cpp = fuzz::emit_fuzz_cpp(&dot_fn, &nodes, 100_000).expect("emit slice fuzz cpp");
        assert!(cpp.contains("AionSlice<float>"));
        assert!(cpp.contains("AionVec"));
        assert!(cpp.contains("kSliceLens = {0, 1, 7, 15, 16, 17, 64, 256}"));
        assert!(cpp.contains("UINT32_C(10000)"));

        let clamp_fn = FnNode {
            lang_epoch: LANG_EPOCH,
            id: "array.clamp_scale".to_owned(),
            intent: "Clamp scale".to_owned(),
            provenance: prov(),
            effects: vec!["mem.arg_mut".to_owned()],
            fp: "strict".to_owned(),
            max_depth: None,
            inputs: vec![
                Param {
                    name: "dst".to_owned(),
                    ty: Type::SliceMut {
                        elem: Box::new(Type::F32),
                    },
                },
                Param {
                    name: "n".to_owned(),
                    ty: Type::U32,
                },
                Param {
                    name: "scale".to_owned(),
                    ty: Type::F32,
                },
                Param {
                    name: "hi".to_owned(),
                    ty: Type::F32,
                },
            ],
            output: Param {
                name: "out".to_owned(),
                ty: Type::U32,
            },
            requires: vec![],
            ensures: vec![],
            scalar_oracle: None,
            body: Expr::Ref("n".to_owned()),
        };
        let clamp_nodes = vec![TopNode::Fn(clamp_fn.clone())];
        assert!(fuzz::can_fuzz_signature(&clamp_fn, &clamp_nodes));
        let clamp_cpp =
            fuzz::emit_fuzz_cpp(&clamp_fn, &clamp_nodes, 50_000).expect("emit clamp fuzz cpp");
        assert!(clamp_cpp.contains("AionSliceMut<float>"));
        assert!(clamp_cpp.contains("UINT32_C(10000)"));
    }

    #[test]
    fn shadow_rustc_emits_wave3_vec_and_simd_ops() {
        let nodes = vec![TopNode::Fn(FnNode {
            lang_epoch: LANG_EPOCH,
            id: "simd.kernel".to_owned(),
            intent: "Exercise Wave 3 Vec and SimdLaneOp".to_owned(),
            provenance: prov(),
            effects: vec!["mem.arg_mut".to_owned()],
            fp: "strict".to_owned(),
            max_depth: None,
            inputs: vec![
                Param {
                    name: "src".to_owned(),
                    ty: Type::Slice {
                        elem: Box::new(Type::F32),
                    },
                },
                Param {
                    name: "dst".to_owned(),
                    ty: Type::SliceMut {
                        elem: Box::new(Type::F32),
                    },
                },
                Param {
                    name: "idx".to_owned(),
                    ty: Type::U32,
                },
            ],
            output: Param {
                name: "out".to_owned(),
                ty: Type::F32,
            },
            requires: vec![],
            ensures: vec![],
            scalar_oracle: None,
            body: Expr::Let {
                name: "va".to_owned(),
                is_mut: false,
                ty: Type::Vec {
                    elem: Box::new(Type::F32),
                    lanes: 16,
                },
                val: Box::new(Expr::SimdLaneOp {
                    op: "vload".to_owned(),
                    elem_type: Type::F32,
                    lanes: 16,
                    args: vec![Expr::Ref("src".to_owned()), Expr::Ref("idx".to_owned())],
                    rounding: None,
                    overflow: None,
                }),
                body: Box::new(Expr::Seq {
                    stmts: vec![Expr::SimdLaneOp {
                        op: "vstore".to_owned(),
                        elem_type: Type::F32,
                        lanes: 16,
                        args: vec![
                            Expr::Ref("dst".to_owned()),
                            Expr::Ref("idx".to_owned()),
                            Expr::SimdLaneOp {
                                op: "vfma".to_owned(),
                                elem_type: Type::F32,
                                lanes: 16,
                                args: vec![
                                    Expr::Ref("va".to_owned()),
                                    Expr::SimdLaneOp {
                                        op: "vsplat".to_owned(),
                                        elem_type: Type::F32,
                                        lanes: 16,
                                        args: vec![Expr::Lit(ScalarLit::F32Bits(2.0f32.to_bits()))],
                                        rounding: None,
                                        overflow: None,
                                    },
                                    Expr::Ref("va".to_owned()),
                                ],
                                rounding: Some("rn".to_owned()),
                                overflow: None,
                            },
                        ],
                        rounding: None,
                        overflow: None,
                    }],
                    tail: Some(Box::new(Expr::SimdLaneOp {
                        op: "vreduce_add".to_owned(),
                        elem_type: Type::F32,
                        lanes: 16,
                        args: vec![Expr::Ref("va".to_owned())],
                        rounding: None,
                        overflow: None,
                    })),
                }),
            },
        })];

        let (rs, _spans) = shadow_rustc::emit_shadow_rust(&nodes);
        assert!(rs.contains("let va: [f32; 16] = "));
        assert!(rs.contains("core::array::from_fn::<f32, 16, _>"));
        assert!(rs.contains("mul_add("));
        assert!(rs.contains("let __dst: &mut [f32] = &mut *(dst);"));
        assert!(!rs.contains("unsafe "));
    }

    #[test]
    fn fuzz_supports_struct_and_enum_state_step() {
        let cfg_struct = StructDecl {
            lang_epoch: LANG_EPOCH,
            id: "ab.Cfg".to_owned(),
            intent: "Step config".to_owned(),
            provenance: prov(),
            effects: vec!["pure".to_owned()],
            align: 8,
            fields: vec![
                Param {
                    name: "max_ticks".to_owned(),
                    ty: Type::U32,
                },
                Param {
                    name: "limit".to_owned(),
                    ty: Type::I32,
                },
            ],
        };
        let state_enum = EnumDecl {
            lang_epoch: LANG_EPOCH,
            id: "ab.State".to_owned(),
            intent: "State machine enum".to_owned(),
            provenance: prov(),
            effects: vec!["pure".to_owned()],
            tag_type: Type::U8,
            exhaustive: true,
            variants: vec![
                EnumVariant {
                    name: "Idle".to_owned(),
                    tag: 0,
                    payload: None,
                },
                EnumVariant {
                    name: "Running".to_owned(),
                    tag: 1,
                    payload: Some(Type::U32),
                },
                EnumVariant {
                    name: "Fault".to_owned(),
                    tag: 2,
                    payload: Some(Type::I32),
                },
            ],
        };
        let step_fn = FnNode {
            lang_epoch: LANG_EPOCH,
            id: "ab.state_step".to_owned(),
            intent: "Advance state enum using config struct".to_owned(),
            provenance: prov(),
            effects: vec!["pure".to_owned()],
            fp: "strict".to_owned(),
            max_depth: None,
            inputs: vec![
                Param {
                    name: "s".to_owned(),
                    ty: Type::Named("ab.State".to_owned()),
                },
                Param {
                    name: "cfg".to_owned(),
                    ty: Type::Named("ab.Cfg".to_owned()),
                },
            ],
            output: Param {
                name: "out".to_owned(),
                ty: Type::Named("ab.State".to_owned()),
            },
            requires: vec![],
            ensures: vec![],
            scalar_oracle: None,
            body: Expr::Match {
                scrutinee: Box::new(Expr::Ref("s".to_owned())),
                arms: vec![
                    MatchArm {
                        pat: Pattern::Enum {
                            enum_id: "ab.State".to_owned(),
                            variant: "Idle".to_owned(),
                            payload: None,
                        },
                        body: Expr::EnumLit {
                            enum_id: "ab.State".to_owned(),
                            variant: "Running".to_owned(),
                            payload: Some(Box::new(Expr::Lit(ScalarLit::U32(1)))),
                        },
                    },
                    MatchArm {
                        pat: Pattern::Enum {
                            enum_id: "ab.State".to_owned(),
                            variant: "Running".to_owned(),
                            payload: Some(Box::new(Pattern::Bind("ticks".to_owned()))),
                        },
                        body: Expr::If {
                            cond: Box::new(Expr::ScalarAlu {
                                op: "lt_u".to_owned(),
                                ty: Type::Bool,
                                args: vec![
                                    Expr::Ref("ticks".to_owned()),
                                    Expr::Field {
                                        base: Box::new(Expr::Ref("cfg".to_owned())),
                                        name: "max_ticks".to_owned(),
                                    },
                                ],
                                overflow: None,
                                rounding: None,
                            }),
                            then_branch: Box::new(Expr::EnumLit {
                                enum_id: "ab.State".to_owned(),
                                variant: "Running".to_owned(),
                                payload: Some(Box::new(Expr::ScalarAlu {
                                    op: "add".to_owned(),
                                    ty: Type::U32,
                                    args: vec![
                                        Expr::Ref("ticks".to_owned()),
                                        Expr::Lit(ScalarLit::U32(1)),
                                    ],
                                    overflow: Some("wrap".to_owned()),
                                    rounding: None,
                                })),
                            }),
                            else_branch: Some(Box::new(Expr::EnumLit {
                                enum_id: "ab.State".to_owned(),
                                variant: "Fault".to_owned(),
                                payload: Some(Box::new(Expr::Field {
                                    base: Box::new(Expr::Ref("cfg".to_owned())),
                                    name: "limit".to_owned(),
                                })),
                            })),
                        },
                    },
                    MatchArm {
                        pat: Pattern::Enum {
                            enum_id: "ab.State".to_owned(),
                            variant: "Fault".to_owned(),
                            payload: Some(Box::new(Pattern::Wild)),
                        },
                        body: Expr::EnumLit {
                            enum_id: "ab.State".to_owned(),
                            variant: "Idle".to_owned(),
                            payload: None,
                        },
                    },
                ],
            },
        };
        let nodes = vec![
            TopNode::Fn(step_fn.clone()),
            TopNode::Enum(state_enum),
            TopNode::Struct(cfg_struct),
        ];
        assert!(fuzz::can_fuzz_signature(&step_fn, &nodes));
        let cpp = fuzz::emit_fuzz_cpp(&step_fn, &nodes, 100_000).expect("emit struct/enum fuzz");
        assert!(cpp.contains("struct aion_ty_ab__State"));
        assert!(cpp.contains("struct aion_ty_ab__Cfg"));
        assert!(cpp.contains("aion_gen_aion_ty_ab__State"));
        assert!(cpp.contains("aion_gen_aion_ty_ab__Cfg"));
        assert!(cpp.contains("payload_Running"));
        assert!(cpp.contains("payload_Fault"));
        assert!(cpp.contains("UINT32_C(100000)"));
    }
}
