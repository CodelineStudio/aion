// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//! 4-way `BLAKE3-256` split hashing (`0xA1..0xA4`), `B2-obj` compact JSON encoding,
//! effect-lattice verification, and specialist anti-spec-tampering lock.

use std::collections::{BTreeMap, BTreeSet};

use crate::cbor::CborValue;
use crate::format::type_to_string;
use crate::{AionDiagnostic, Expr, NodeHashes, Param, ScalarLit, TopNode, Type};

const TAG_CONTRACT: u8 = 0xA1;
const TAG_ORACLE: u8 = 0xA2;
const TAG_BODY: u8 = 0xA3;
const TAG_POLICY: u8 = 0xA4;

fn blake3_domain_hex(domain_tag: u8, value: &CborValue) -> String {
    let encoded = value.encode();
    let mut hasher = blake3::Hasher::new();
    hasher.update(&[domain_tag]);
    hasher.update(&encoded);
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

fn cbor_text(s: &str) -> CborValue {
    CborValue::Text(s.to_string())
}

fn cbor_type(ty: &Type) -> CborValue {
    match ty {
        Type::U8 => cbor_text("u8"),
        Type::U16 => cbor_text("u16"),
        Type::U32 => cbor_text("u32"),
        Type::U64 => cbor_text("u64"),
        Type::I8 => cbor_text("i8"),
        Type::I16 => cbor_text("i16"),
        Type::I32 => cbor_text("i32"),
        Type::I64 => cbor_text("i64"),
        Type::F16 => cbor_text("f16"),
        Type::Bf16 => cbor_text("bf16"),
        Type::F32 => cbor_text("f32"),
        Type::F64 => cbor_text("f64"),
        Type::Bool => cbor_text("bool"),
        Type::Unit => cbor_text("unit"),
        Type::Named(n) => CborValue::Array(vec![cbor_text("Named"), cbor_text(n)]),
        Type::Array { elem, len } => CborValue::Array(vec![
            cbor_text("Array"),
            cbor_type(elem),
            CborValue::UInt(u64::from(*len)),
        ]),
        Type::Slice { elem } => CborValue::Array(vec![cbor_text("Slice"), cbor_type(elem)]),
        Type::SliceMut { elem } => CborValue::Array(vec![cbor_text("SliceMut"), cbor_type(elem)]),
    }
}

fn cbor_param(p: &Param) -> CborValue {
    CborValue::Array(vec![cbor_text(&p.name), cbor_type(&p.ty)])
}

fn cbor_effects(effects: &[String]) -> CborValue {
    let mut sorted = effects.to_vec();
    sorted.sort();
    sorted.dedup();
    CborValue::Array(sorted.into_iter().map(CborValue::Text).collect())
}

fn cbor_scalar_lit(lit: &ScalarLit) -> CborValue {
    match lit {
        ScalarLit::U8(v) => CborValue::Array(vec![cbor_text("u8"), CborValue::UInt(u64::from(*v))]),
        ScalarLit::U16(v) => CborValue::Array(vec![cbor_text("u16"), CborValue::UInt(u64::from(*v))]),
        ScalarLit::U32(v) => CborValue::Array(vec![cbor_text("u32"), CborValue::UInt(u64::from(*v))]),
        ScalarLit::U64(v) => CborValue::Array(vec![cbor_text("u64"), CborValue::UInt(*v)]),
        ScalarLit::I8(v) => CborValue::Array(vec![
            cbor_text("i8"),
            if *v < 0 {
                CborValue::NegInt(i64::from(*v))
            } else {
                CborValue::UInt(*v as u64)
            },
        ]),
        ScalarLit::I16(v) => CborValue::Array(vec![
            cbor_text("i16"),
            if *v < 0 {
                CborValue::NegInt(i64::from(*v))
            } else {
                CborValue::UInt(*v as u64)
            },
        ]),
        ScalarLit::I32(v) => CborValue::Array(vec![
            cbor_text("i32"),
            if *v < 0 {
                CborValue::NegInt(i64::from(*v))
            } else {
                CborValue::UInt(*v as u64)
            },
        ]),
        ScalarLit::I64(v) => CborValue::Array(vec![
            cbor_text("i64"),
            if *v < 0 {
                CborValue::NegInt(*v)
            } else {
                CborValue::UInt(*v as u64)
            },
        ]),
        // Hash raw IEEE-754 bit patterns so -0.0 and distinct NaN payloads never collide.
        ScalarLit::F32Bits(bits) => {
            CborValue::Array(vec![cbor_text("f32b"), CborValue::UInt(u64::from(*bits))])
        }
        ScalarLit::F64Bits(bits) => {
            CborValue::Array(vec![cbor_text("f64b"), CborValue::UInt(*bits)])
        }
        ScalarLit::Bool(b) => CborValue::Array(vec![cbor_text("bool"), CborValue::Bool(*b)]),
    }
}

fn cbor_opt_type(ty: &Option<Type>) -> CborValue {
    match ty {
        Some(t) => cbor_type(t),
        None => CborValue::Null,
    }
}

fn cbor_opt_str(s: &Option<String>) -> CborValue {
    match s {
        Some(v) => cbor_text(v),
        None => CborValue::Null,
    }
}

fn cbor_expr(expr: &Expr) -> CborValue {
    match expr {
        Expr::Unit => CborValue::Array(vec![cbor_text("U")]),
        Expr::Ref(name) => CborValue::Array(vec![cbor_text("R"), cbor_text(name)]),
        Expr::Lit(lit) => CborValue::Array(vec![cbor_text("Lt"), cbor_scalar_lit(lit)]),
        Expr::ByteLit(bytes) => CborValue::Array(vec![cbor_text("Bl"), CborValue::Bytes(bytes.clone())]),
        Expr::ArrayLit { elem, len, elems } => CborValue::Array(vec![
            cbor_text("Ar"),
            cbor_type(elem),
            CborValue::UInt(u64::from(*len)),
            CborValue::Array(elems.iter().map(cbor_expr).collect()),
        ]),
        Expr::Call {
            callee,
            args,
            ret_type,
        } => CborValue::Array(vec![
            cbor_text("C"),
            cbor_text(callee),
            CborValue::Array(args.iter().map(cbor_expr).collect()),
            cbor_opt_type(ret_type),
        ]),
        Expr::SliceView {
            base,
            offset,
            len,
            is_mut,
            elem_type,
        } => CborValue::Array(vec![
            cbor_text("Sv"),
            cbor_expr(base),
            cbor_expr(offset),
            cbor_expr(len),
            CborValue::Bool(*is_mut),
            cbor_opt_type(elem_type),
        ]),
        Expr::ScalarAlu {
            op,
            ty,
            args,
            overflow,
            rounding,
        } => CborValue::Array(vec![
            cbor_text("Al"),
            cbor_text(op),
            cbor_type(ty),
            CborValue::Array(args.iter().map(cbor_expr).collect()),
            cbor_opt_str(overflow),
            cbor_opt_str(rounding),
        ]),
        Expr::If {
            cond,
            then_branch,
            else_branch,
        } => CborValue::Array(vec![
            cbor_text("If"),
            cbor_expr(cond),
            cbor_expr(then_branch),
            match else_branch {
                Some(eb) => cbor_expr(eb),
                None => CborValue::Null,
            },
        ]),
        Expr::Let {
            name,
            is_mut,
            ty,
            val,
            body,
        } => CborValue::Array(vec![
            cbor_text("L"),
            cbor_text(name),
            CborValue::Bool(*is_mut),
            cbor_type(ty),
            cbor_expr(val),
            cbor_expr(body),
        ]),
        Expr::Return(v) => CborValue::Array(vec![cbor_text("Rt"), cbor_expr(v)]),
        Expr::Seq { stmts, tail } => CborValue::Array(vec![
            cbor_text("Sq"),
            CborValue::Array(stmts.iter().map(cbor_expr).collect()),
            match tail {
                Some(t) => cbor_expr(t),
                None => CborValue::Null,
            },
        ]),
    }
}

/// Compute 4-way split `BLAKE3-256` hashes over RFC 8949 §4.2 deterministic CBOR.
///
/// Metadata (`intent`, `provenance`) is intentionally excluded from `0xA1..0xA4` so
/// documentation edits never perturb content-addressed node identity.
pub fn compute_node_hashes(node: &TopNode) -> NodeHashes {
    match node {
        TopNode::Fn(f) => {
            let contract = CborValue::Map(vec![
                (cbor_text("k"), cbor_text("Fn")),
                (cbor_text("e"), CborValue::UInt(u64::from(f.lang_epoch))),
                (cbor_text("i"), cbor_text(&f.id)),
                (cbor_text("ef"), cbor_effects(&f.effects)),
                (cbor_text("fp"), cbor_text(&f.fp)),
                (
                    cbor_text("ps"),
                    CborValue::Array(f.inputs.iter().map(cbor_param).collect()),
                ),
                (cbor_text("o"), cbor_param(&f.output)),
            ]);
            let oracle = CborValue::Null;
            let body = cbor_expr(&f.body);
            let policy = CborValue::Map(vec![]);

            NodeHashes {
                contract_hash: blake3_domain_hex(TAG_CONTRACT, &contract),
                oracle_hash: blake3_domain_hex(TAG_ORACLE, &oracle),
                body_hash: blake3_domain_hex(TAG_BODY, &body),
                policy_hash: blake3_domain_hex(TAG_POLICY, &policy),
            }
        }
        TopNode::ExternCpp(e) => {
            let contract = CborValue::Map(vec![
                (cbor_text("k"), cbor_text("Ext")),
                (cbor_text("e"), CborValue::UInt(u64::from(e.lang_epoch))),
                (cbor_text("i"), cbor_text(&e.id)),
                (cbor_text("ef"), cbor_effects(&e.effects)),
                (cbor_text("ab"), cbor_text(&e.abi)),
                (cbor_text("li"), cbor_text(&e.lib_id)),
                (cbor_text("sv"), cbor_text(&e.semver)),
                (cbor_text("sy"), cbor_text(&e.symbol)),
                (cbor_text("tr"), cbor_text(&e.trampoline)),
                (cbor_text("mx"), CborValue::Bool(e.mxcsr_guard)),
                (cbor_text("vz"), CborValue::Bool(e.vzeroupper)),
                (
                    cbor_text("ps"),
                    CborValue::Array(e.inputs.iter().map(cbor_param).collect()),
                ),
                (cbor_text("o"), cbor_param(&e.output)),
            ]);
            let oracle = CborValue::Null;
            let body = CborValue::Map(vec![
                (cbor_text("k"), cbor_text("Ext")),
                (cbor_text("li"), cbor_text(&e.lib_id)),
                (cbor_text("sv"), cbor_text(&e.semver)),
                (cbor_text("sy"), cbor_text(&e.symbol)),
                (cbor_text("tr"), cbor_text(&e.trampoline)),
            ]);
            let policy = CborValue::Map(vec![]);

            NodeHashes {
                contract_hash: blake3_domain_hex(TAG_CONTRACT, &contract),
                oracle_hash: blake3_domain_hex(TAG_ORACLE, &oracle),
                body_hash: blake3_domain_hex(TAG_BODY, &body),
                policy_hash: blake3_domain_hex(TAG_POLICY, &policy),
            }
        }
    }
}

/// Encode a `TopNode` into compact `B2-obj` JSON object representation (`k:"Fn"`/`"Ext"`, `li`, `df`, `mx`).
pub fn encode_b2_obj(node: &TopNode) -> serde_json::Value {
    match node {
        TopNode::Fn(f) => {
            let mut effs = f.effects.clone();
            effs.sort();
            effs.dedup();
            serde_json::json!({
                "k": "Fn",
                "e": f.lang_epoch,
                "i": f.id,
                "in": f.intent,
                "pr": {
                    "a": f.provenance.author,
                    "e": f.provenance.epoch,
                    "t": f.provenance.tool,
                },
                "ef": effs,
                "fp": f.fp,
                "ps": f.inputs.iter().map(encode_param_b2).collect::<Vec<_>>(),
                "o": encode_param_b2(&f.output),
                "b": encode_expr_b2(&f.body),
            })
        }
        TopNode::ExternCpp(e) => {
            let mut effs = e.effects.clone();
            effs.sort();
            effs.dedup();
            serde_json::json!({
                "k": "Ext",
                "e": e.lang_epoch,
                "i": e.id,
                "in": e.intent,
                "pr": {
                    "a": e.provenance.author,
                    "e": e.provenance.epoch,
                    "t": e.provenance.tool,
                },
                "ef": effs,
                "ab": e.abi,
                "li": e.lib_id,
                "sv": e.semver,
                "sy": e.symbol,
                "tr": e.trampoline,
                "df": serde_json::Value::Null,
                "mx": e.mxcsr_guard,
                "vz": e.vzeroupper,
                "ps": e.inputs.iter().map(encode_param_b2).collect::<Vec<_>>(),
                "o": encode_param_b2(&e.output),
            })
        }
    }
}

fn encode_param_b2(p: &Param) -> serde_json::Value {
    serde_json::json!({
        "n": p.name,
        "t": type_to_string(&p.ty),
    })
}

fn encode_scalar_b2(lit: &ScalarLit) -> serde_json::Value {
    match lit {
        ScalarLit::U8(v) => serde_json::json!({"t": "u8", "v": v}),
        ScalarLit::U16(v) => serde_json::json!({"t": "u16", "v": v}),
        ScalarLit::U32(v) => serde_json::json!({"t": "u32", "v": v}),
        ScalarLit::U64(v) => serde_json::json!({"t": "u64", "v": v}),
        ScalarLit::I8(v) => serde_json::json!({"t": "i8", "v": v}),
        ScalarLit::I16(v) => serde_json::json!({"t": "i16", "v": v}),
        ScalarLit::I32(v) => serde_json::json!({"t": "i32", "v": v}),
        ScalarLit::I64(v) => serde_json::json!({"t": "i64", "v": v}),
        ScalarLit::F32Bits(v) => serde_json::json!({"t": "f32", "b": v}),
        ScalarLit::F64Bits(v) => serde_json::json!({"t": "f64", "b": v}),
        ScalarLit::Bool(v) => serde_json::json!({"t": "bool", "v": v}),
    }
}

fn encode_expr_b2(expr: &Expr) -> serde_json::Value {
    match expr {
        Expr::Unit => serde_json::json!({"k": "U"}),
        Expr::Ref(name) => serde_json::json!({"k": "R", "n": name}),
        Expr::Lit(lit) => serde_json::json!({"k": "Lt", "l": encode_scalar_b2(lit)}),
        Expr::ByteLit(bytes) => serde_json::json!({"k": "Bl", "v": bytes}),
        Expr::ArrayLit { elem, len, elems } => serde_json::json!({
            "k": "Ar",
            "t": type_to_string(elem),
            "n": len,
            "es": elems.iter().map(encode_expr_b2).collect::<Vec<_>>(),
        }),
        Expr::Call {
            callee,
            args,
            ret_type,
        } => {
            let mut m = serde_json::Map::new();
            m.insert("k".to_string(), serde_json::json!("C"));
            m.insert("f".to_string(), serde_json::json!(callee));
            m.insert(
                "as".to_string(),
                serde_json::Value::Array(args.iter().map(encode_expr_b2).collect()),
            );
            if let Some(rt) = ret_type {
                m.insert("rt".to_string(), serde_json::json!(type_to_string(rt)));
            }
            serde_json::Value::Object(m)
        }
        Expr::SliceView {
            base,
            offset,
            len,
            is_mut,
            elem_type,
        } => {
            let mut m = serde_json::Map::new();
            m.insert("k".to_string(), serde_json::json!("Sv"));
            m.insert("b".to_string(), encode_expr_b2(base));
            m.insert("o".to_string(), encode_expr_b2(offset));
            m.insert("n".to_string(), encode_expr_b2(len));
            m.insert("m".to_string(), serde_json::json!(is_mut));
            if let Some(et) = elem_type {
                m.insert("t".to_string(), serde_json::json!(type_to_string(et)));
            }
            serde_json::Value::Object(m)
        }
        Expr::ScalarAlu {
            op,
            ty,
            args,
            overflow,
            rounding,
        } => {
            let mut m = serde_json::Map::new();
            m.insert("k".to_string(), serde_json::json!("Al"));
            m.insert("op".to_string(), serde_json::json!(op));
            m.insert("t".to_string(), serde_json::json!(type_to_string(ty)));
            m.insert(
                "as".to_string(),
                serde_json::Value::Array(args.iter().map(encode_expr_b2).collect()),
            );
            if let Some(ov) = overflow {
                m.insert("ov".to_string(), serde_json::json!(ov));
            }
            if let Some(rn) = rounding {
                m.insert("rn".to_string(), serde_json::json!(rn));
            }
            serde_json::Value::Object(m)
        }
        Expr::If {
            cond,
            then_branch,
            else_branch,
        } => {
            let mut m = serde_json::Map::new();
            m.insert("k".to_string(), serde_json::json!("If"));
            m.insert("c".to_string(), encode_expr_b2(cond));
            m.insert("th".to_string(), encode_expr_b2(then_branch));
            if let Some(eb) = else_branch {
                m.insert("el".to_string(), encode_expr_b2(eb));
            }
            serde_json::Value::Object(m)
        }
        Expr::Let {
            name,
            is_mut,
            ty,
            val,
            body,
        } => serde_json::json!({
            "k": "L",
            "n": name,
            "m": is_mut,
            "t": type_to_string(ty),
            "v": encode_expr_b2(val),
            "b": encode_expr_b2(body),
        }),
        Expr::Return(v) => serde_json::json!({"k": "Rt", "v": encode_expr_b2(v)}),
        Expr::Seq { stmts, tail } => {
            let mut m = serde_json::Map::new();
            m.insert("k".to_string(), serde_json::json!("Sq"));
            m.insert(
                "ss".to_string(),
                serde_json::Value::Array(stmts.iter().map(encode_expr_b2).collect()),
            );
            if let Some(t) = tail {
                m.insert("tl".to_string(), encode_expr_b2(t));
            }
            serde_json::Value::Object(m)
        }
    }
}

/// Enforce the closed effect lattice: caller's declared effects must be a superset of every callee's.
pub fn verify_effect_lattice(nodes: &[TopNode]) -> Result<(), AionDiagnostic> {
    let mut table: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for node in nodes {
        let effs: BTreeSet<&str> = node
            .effects()
            .iter()
            .map(String::as_str)
            .filter(|&e| e != "pure")
            .collect();
        table.insert(node.id(), effs);
    }

    for node in nodes {
        if let TopNode::Fn(f) = node {
            let caller_effs = table.get(f.id.as_str()).cloned().unwrap_or_default();
            let mut callees = Vec::new();
            collect_callees(&f.body, &mut callees);
            for callee in callees {
                if let Some(callee_effs) = table.get(callee) {
                    let missing: Vec<&str> = callee_effs
                        .difference(&caller_effs)
                        .copied()
                        .collect();
                    if !missing.is_empty() {
                        return Err(AionDiagnostic {
                            error_code: "EFFECT_VIOLATION".to_string(),
                            node_id: f.id.clone(),
                            violated_clause_idx: -1,
                            minimal_counterexample_inputs: serde_json::json!({
                                "callee": callee,
                                "missing": missing,
                            }),
                            suggested_ast_repair_op: format!(
                                "add_effects({})",
                                missing.join(",")
                            ),
                        });
                    }
                }
            }
        }
    }
    Ok(())
}

fn collect_callees<'a>(expr: &'a Expr, out: &mut Vec<&'a str>) {
    match expr {
        Expr::Unit | Expr::Ref(_) | Expr::Lit(_) | Expr::ByteLit(_) => {}
        Expr::ArrayLit { elems, .. } => {
            for e in elems {
                collect_callees(e, out);
            }
        }
        Expr::Call { callee, args, .. } => {
            out.push(callee.as_str());
            for a in args {
                collect_callees(a, out);
            }
        }
        Expr::SliceView {
            base, offset, len, ..
        } => {
            collect_callees(base, out);
            collect_callees(offset, out);
            collect_callees(len, out);
        }
        Expr::ScalarAlu { args, .. } => {
            for a in args {
                collect_callees(a, out);
            }
        }
        Expr::If {
            cond,
            then_branch,
            else_branch,
        } => {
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
        Expr::Return(v) => collect_callees(v, out),
        Expr::Seq { stmts, tail } => {
            for s in stmts {
                collect_callees(s, out);
            }
            if let Some(t) = tail {
                collect_callees(t, out);
            }
        }
    }
}

/// Cryptographically lock `0xA1` (`contract_hash`) and `0xA2` (`oracle_hash`) against tampering.
pub fn verify_specialist_lock(before: &TopNode, after: &TopNode) -> Result<(), AionDiagnostic> {
    let bh = compute_node_hashes(before);
    let ah = compute_node_hashes(after);

    if bh.contract_hash != ah.contract_hash {
        return Err(AionDiagnostic {
            error_code: "CONTRACT_HASH_MISMATCH".to_string(),
            node_id: after.id().to_string(),
            violated_clause_idx: 0,
            minimal_counterexample_inputs: serde_json::json!({
                "before": bh.contract_hash,
                "after": ah.contract_hash,
            }),
            suggested_ast_repair_op: "restore_contract".to_string(),
        });
    }
    if bh.oracle_hash != ah.oracle_hash {
        return Err(AionDiagnostic {
            error_code: "ORACLE_HASH_MISMATCH".to_string(),
            node_id: after.id().to_string(),
            violated_clause_idx: 1,
            minimal_counterexample_inputs: serde_json::json!({
                "before": bh.oracle_hash,
                "after": ah.oracle_hash,
            }),
            suggested_ast_repair_op: "restore_oracle".to_string(),
        });
    }
    Ok(())
}
