// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//! 4-way `BLAKE3-256` split hashing (`0xA1..0xA4`), `B2-obj` compact JSON encoding,
//! effect-lattice verification, and specialist anti-spec-tampering lock.

use std::collections::{BTreeMap, BTreeSet};

use crate::cbor::CborValue;
use crate::format::type_to_string;
use crate::{
    AionDiagnostic, EnumDecl, EnumVariant, Expr, ExternCppNode, FnNode, MAX_AST_DEPTH, MatchArm,
    NodeHashes, Param, Pattern, Provenance, ScalarLit, StructDecl, TopNode, Type,
};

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
        Type::Vec { elem, lanes } => CborValue::Array(vec![
            cbor_text("Vec"),
            cbor_type(elem),
            CborValue::UInt(u64::from(*lanes)),
        ]),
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

fn cbor_i64(v: i64) -> CborValue {
    if v < 0 {
        CborValue::NegInt(v)
    } else {
        CborValue::UInt(v as u64)
    }
}

fn cbor_opt_expr(expr: &Option<Box<Expr>>) -> CborValue {
    match expr {
        Some(e) => cbor_expr(e),
        None => CborValue::Null,
    }
}

fn cbor_opt_u32(v: &Option<u32>) -> CborValue {
    match v {
        Some(n) => CborValue::UInt(u64::from(*n)),
        None => CborValue::Null,
    }
}

fn cbor_pattern(pat: &Pattern) -> CborValue {
    match pat {
        Pattern::Wild => CborValue::Array(vec![cbor_text("W")]),
        Pattern::Bind(name) => CborValue::Array(vec![cbor_text("B"), cbor_text(name)]),
        Pattern::Lit(lit) => CborValue::Array(vec![cbor_text("Lt"), cbor_scalar_lit(lit)]),
        Pattern::Enum {
            enum_id,
            variant,
            payload,
        } => CborValue::Array(vec![
            cbor_text("En"),
            cbor_text(enum_id),
            cbor_text(variant),
            match payload {
                Some(p) => cbor_pattern(p),
                None => CborValue::Null,
            },
        ]),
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
        Expr::SimdLaneOp {
            op,
            elem_type,
            lanes,
            args,
            rounding,
            overflow,
        } => CborValue::Array(vec![
            cbor_text("Sv"),
            cbor_text(op),
            cbor_type(elem_type),
            CborValue::UInt(u64::from(*lanes)),
            CborValue::Array(args.iter().map(cbor_expr).collect()),
            cbor_opt_str(rounding),
            cbor_opt_str(overflow),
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
        Expr::StructLit { struct_id, fields } => CborValue::Array(vec![
            cbor_text("Sl"),
            cbor_text(struct_id),
            CborValue::Array(
                fields
                    .iter()
                    .map(|(k, v)| CborValue::Array(vec![cbor_text(k), cbor_expr(v)]))
                    .collect(),
            ),
        ]),
        Expr::Field { base, name } => {
            CborValue::Array(vec![cbor_text("Fd"), cbor_expr(base), cbor_text(name)])
        }
        Expr::EnumLit {
            enum_id,
            variant,
            payload,
        } => CborValue::Array(vec![
            cbor_text("El"),
            cbor_text(enum_id),
            cbor_text(variant),
            cbor_opt_expr(payload),
        ]),
        Expr::Match { scrutinee, arms } => CborValue::Array(vec![
            cbor_text("Mt"),
            cbor_expr(scrutinee),
            CborValue::Array(
                arms.iter()
                    .map(|a| CborValue::Array(vec![cbor_pattern(&a.pat), cbor_expr(&a.body)]))
                    .collect(),
            ),
        ]),
        Expr::IndexGet {
            base,
            index,
            elem_type,
        } => CborValue::Array(vec![
            cbor_text("Ig"),
            cbor_expr(base),
            cbor_expr(index),
            cbor_type(elem_type),
        ]),
        Expr::SetMut {
            target,
            field,
            index,
            val,
            body,
        } => CborValue::Array(vec![
            cbor_text("Sm"),
            cbor_text(target),
            cbor_opt_str(field),
            cbor_opt_expr(index),
            cbor_expr(val),
            cbor_expr(body),
        ]),
        Expr::ForRange {
            var,
            ty,
            start,
            end,
            step,
            unroll,
            invariant,
            decreases,
            body,
        } => CborValue::Array(vec![
            cbor_text("Fr"),
            cbor_text(var),
            cbor_type(ty),
            cbor_expr(start),
            cbor_expr(end),
            cbor_opt_expr(step),
            cbor_opt_u32(unroll),
            cbor_opt_expr(invariant),
            cbor_opt_expr(decreases),
            cbor_expr(body),
        ]),
        Expr::While {
            max_iters,
            invariant,
            decreases,
            cond,
            body,
        } => CborValue::Array(vec![
            cbor_text("Wh"),
            CborValue::UInt(u64::from(*max_iters)),
            cbor_opt_expr(invariant),
            cbor_expr(decreases),
            cbor_expr(cond),
            cbor_expr(body),
        ]),
        Expr::Break => CborValue::Array(vec![cbor_text("Br")]),
        Expr::Continue => CborValue::Array(vec![cbor_text("Co")]),
        Expr::Assert(e) => CborValue::Array(vec![cbor_text("As"), cbor_expr(e)]),
        Expr::Unreachable => CborValue::Array(vec![cbor_text("Ur")]),
    }
}

/// Compute 4-way split `BLAKE3-256` hashes over RFC 8949 §4.2 deterministic CBOR.
///
/// Metadata (`intent`, `provenance`) is intentionally excluded from `0xA1..0xA4` so
/// documentation edits never perturb content-addressed node identity.
pub fn compute_node_hashes(node: &TopNode) -> NodeHashes {
    match node {
        TopNode::Fn(f) => {
            let mut contract_entries = vec![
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
            ];
            if let Some(md) = f.max_depth {
                contract_entries.push((cbor_text("md"), CborValue::UInt(u64::from(md))));
            }
            if !f.requires.is_empty() {
                contract_entries.push((
                    cbor_text("req"),
                    CborValue::Array(f.requires.iter().map(cbor_expr).collect()),
                ));
            }
            if !f.ensures.is_empty() {
                contract_entries.push((
                    cbor_text("ens"),
                    CborValue::Array(f.ensures.iter().map(cbor_expr).collect()),
                ));
            }
            let contract = CborValue::Map(contract_entries);
            let oracle = match &f.scalar_oracle {
                Some(expr) => cbor_expr(expr),
                None => CborValue::Null,
            };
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
        TopNode::Struct(s) => {
            let contract = CborValue::Map(vec![
                (cbor_text("k"), cbor_text("St")),
                (cbor_text("e"), CborValue::UInt(u64::from(s.lang_epoch))),
                (cbor_text("i"), cbor_text(&s.id)),
                (cbor_text("ef"), cbor_effects(&s.effects)),
                (cbor_text("al"), CborValue::UInt(u64::from(s.align))),
                (
                    cbor_text("fs"),
                    CborValue::Array(s.fields.iter().map(cbor_param).collect()),
                ),
            ]);
            let oracle = CborValue::Null;
            let body = CborValue::Map(vec![]);
            let policy = CborValue::Map(vec![]);

            NodeHashes {
                contract_hash: blake3_domain_hex(TAG_CONTRACT, &contract),
                oracle_hash: blake3_domain_hex(TAG_ORACLE, &oracle),
                body_hash: blake3_domain_hex(TAG_BODY, &body),
                policy_hash: blake3_domain_hex(TAG_POLICY, &policy),
            }
        }
        TopNode::Enum(e) => {
            let variants = e
                .variants
                .iter()
                .map(|v| {
                    CborValue::Array(vec![
                        cbor_text(&v.name),
                        cbor_i64(v.tag),
                        cbor_opt_type(&v.payload),
                    ])
                })
                .collect();
            let contract = CborValue::Map(vec![
                (cbor_text("k"), cbor_text("En")),
                (cbor_text("e"), CborValue::UInt(u64::from(e.lang_epoch))),
                (cbor_text("i"), cbor_text(&e.id)),
                (cbor_text("ef"), cbor_effects(&e.effects)),
                (cbor_text("tt"), cbor_type(&e.tag_type)),
                (cbor_text("ex"), CborValue::Bool(e.exhaustive)),
                (cbor_text("vs"), CborValue::Array(variants)),
            ]);
            let oracle = CborValue::Null;
            let body = CborValue::Map(vec![]);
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
            let mut m = serde_json::Map::new();
            m.insert("k".to_string(), serde_json::json!("Fn"));
            m.insert("e".to_string(), serde_json::json!(f.lang_epoch));
            m.insert("i".to_string(), serde_json::json!(f.id));
            m.insert("in".to_string(), serde_json::json!(f.intent));
            m.insert(
                "pr".to_string(),
                serde_json::json!({
                    "a": f.provenance.author,
                    "e": f.provenance.epoch,
                    "t": f.provenance.tool,
                }),
            );
            m.insert("ef".to_string(), serde_json::json!(effs));
            m.insert("fp".to_string(), serde_json::json!(f.fp));
            if let Some(md) = f.max_depth {
                m.insert("md".to_string(), serde_json::json!(md));
            }
            m.insert(
                "ps".to_string(),
                serde_json::Value::Array(f.inputs.iter().map(encode_param_b2).collect()),
            );
            m.insert("o".to_string(), encode_param_b2(&f.output));
            if !f.requires.is_empty() {
                m.insert(
                    "req".to_string(),
                    serde_json::Value::Array(f.requires.iter().map(encode_expr_b2).collect()),
                );
            }
            if !f.ensures.is_empty() {
                m.insert(
                    "ens".to_string(),
                    serde_json::Value::Array(f.ensures.iter().map(encode_expr_b2).collect()),
                );
            }
            if let Some(oracle) = &f.scalar_oracle {
                m.insert("or".to_string(), encode_expr_b2(oracle));
            }
            m.insert("b".to_string(), encode_expr_b2(&f.body));
            serde_json::Value::Object(m)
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
        TopNode::Struct(s) => {
            let mut effs = s.effects.clone();
            effs.sort();
            effs.dedup();
            serde_json::json!({
                "k": "St",
                "e": s.lang_epoch,
                "i": s.id,
                "in": s.intent,
                "pr": {
                    "a": s.provenance.author,
                    "e": s.provenance.epoch,
                    "t": s.provenance.tool,
                },
                "ef": effs,
                "al": s.align,
                "fs": s.fields.iter().map(encode_param_b2).collect::<Vec<_>>(),
            })
        }
        TopNode::Enum(e) => {
            let mut effs = e.effects.clone();
            effs.sort();
            effs.dedup();
            serde_json::json!({
                "k": "En",
                "e": e.lang_epoch,
                "i": e.id,
                "in": e.intent,
                "pr": {
                    "a": e.provenance.author,
                    "e": e.provenance.epoch,
                    "t": e.provenance.tool,
                },
                "ef": effs,
                "tt": type_to_string(&e.tag_type),
                "ex": e.exhaustive,
                "vs": e.variants.iter().map(|v| {
                    let mut m = serde_json::Map::new();
                    m.insert("n".to_string(), serde_json::json!(v.name));
                    m.insert("tg".to_string(), serde_json::json!(v.tag));
                    if let Some(pl) = &v.payload {
                        m.insert("pl".to_string(), serde_json::json!(type_to_string(pl)));
                    }
                    serde_json::Value::Object(m)
                }).collect::<Vec<_>>(),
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
        Expr::SimdLaneOp {
            op,
            elem_type,
            lanes,
            args,
            rounding,
            overflow,
        } => {
            let mut m = serde_json::Map::new();
            m.insert("k".to_string(), serde_json::json!("Sv"));
            m.insert("op".to_string(), serde_json::json!(op));
            m.insert("t".to_string(), serde_json::json!(type_to_string(elem_type)));
            m.insert("l".to_string(), serde_json::json!(lanes));
            m.insert(
                "as".to_string(),
                serde_json::Value::Array(args.iter().map(encode_expr_b2).collect()),
            );
            if let Some(rn) = rounding {
                m.insert("rn".to_string(), serde_json::json!(rn));
            }
            if let Some(ov) = overflow {
                m.insert("ov".to_string(), serde_json::json!(ov));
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
        Expr::StructLit { struct_id, fields } => serde_json::json!({
            "k": "Sl",
            "id": struct_id,
            "fs": fields.iter().map(|(k, v)| serde_json::json!([k, encode_expr_b2(v)])).collect::<Vec<_>>(),
        }),
        Expr::Field { base, name } => serde_json::json!({
            "k": "Fd",
            "b": encode_expr_b2(base),
            "n": name,
        }),
        Expr::EnumLit {
            enum_id,
            variant,
            payload,
        } => {
            let mut m = serde_json::Map::new();
            m.insert("k".to_string(), serde_json::json!("El"));
            m.insert("id".to_string(), serde_json::json!(enum_id));
            m.insert("v".to_string(), serde_json::json!(variant));
            if let Some(p) = payload {
                m.insert("p".to_string(), encode_expr_b2(p));
            }
            serde_json::Value::Object(m)
        }
        Expr::Match { scrutinee, arms } => serde_json::json!({
            "k": "X",
            "s": encode_expr_b2(scrutinee),
            "as": arms.iter().map(|a| serde_json::json!({
                "p": encode_pattern_b2(&a.pat),
                "b": encode_expr_b2(&a.body),
            })).collect::<Vec<_>>(),
        }),
        Expr::IndexGet {
            base,
            index,
            elem_type,
        } => serde_json::json!({
            "k": "Ig",
            "b": encode_expr_b2(base),
            "i": encode_expr_b2(index),
            "t": type_to_string(elem_type),
        }),
        Expr::SetMut {
            target,
            field,
            index,
            val,
            body,
        } => {
            let mut m = serde_json::Map::new();
            m.insert("k".to_string(), serde_json::json!("Sm"));
            m.insert("tg".to_string(), serde_json::json!(target));
            if let Some(f) = field {
                m.insert("f".to_string(), serde_json::json!(f));
            }
            if let Some(idx) = index {
                m.insert("i".to_string(), encode_expr_b2(idx));
            }
            m.insert("v".to_string(), encode_expr_b2(val));
            m.insert("b".to_string(), encode_expr_b2(body));
            serde_json::Value::Object(m)
        }
        Expr::ForRange {
            var,
            ty,
            start,
            end,
            step,
            unroll,
            invariant,
            decreases,
            body,
        } => {
            let mut m = serde_json::Map::new();
            m.insert("k".to_string(), serde_json::json!("Fr"));
            m.insert("vr".to_string(), serde_json::json!(var));
            m.insert("t".to_string(), serde_json::json!(type_to_string(ty)));
            m.insert("st".to_string(), encode_expr_b2(start));
            m.insert("en".to_string(), encode_expr_b2(end));
            if let Some(sp) = step {
                m.insert("sp".to_string(), encode_expr_b2(sp));
            }
            if let Some(u) = unroll {
                m.insert("un".to_string(), serde_json::json!(u));
            }
            if let Some(inv) = invariant {
                m.insert("iv".to_string(), encode_expr_b2(inv));
            }
            if let Some(dec) = decreases {
                m.insert("dc".to_string(), encode_expr_b2(dec));
            }
            m.insert("b".to_string(), encode_expr_b2(body));
            serde_json::Value::Object(m)
        }
        Expr::While {
            max_iters,
            invariant,
            decreases,
            cond,
            body,
        } => {
            let mut m = serde_json::Map::new();
            m.insert("k".to_string(), serde_json::json!("Wh"));
            m.insert("mi".to_string(), serde_json::json!(max_iters));
            if let Some(inv) = invariant {
                m.insert("iv".to_string(), encode_expr_b2(inv));
            }
            m.insert("dc".to_string(), encode_expr_b2(decreases));
            m.insert("c".to_string(), encode_expr_b2(cond));
            m.insert("b".to_string(), encode_expr_b2(body));
            serde_json::Value::Object(m)
        }
        Expr::Break => serde_json::json!({"k": "Br"}),
        Expr::Continue => serde_json::json!({"k": "Co"}),
        Expr::Assert(e) => serde_json::json!({"k": "As", "e": encode_expr_b2(e)}),
        Expr::Unreachable => serde_json::json!({"k": "Ur"}),
    }
}

const MAX_B2_DECODE_DEPTH: usize = MAX_AST_DEPTH * 4;

fn b2_diag(error_code: &str, node_id: &str, detail: &str, repair: &str) -> AionDiagnostic {
    AionDiagnostic {
        error_code: error_code.to_string(),
        node_id: node_id.to_string(),
        violated_clause_idx: -1,
        minimal_counterexample_inputs: serde_json::json!({ "detail": detail }),
        suggested_ast_repair_op: repair.to_string(),
    }
}

fn b2_obj<'a>(
    val: &'a serde_json::Value,
    node_id: &str,
    ctx: &str,
) -> Result<&'a serde_json::Map<String, serde_json::Value>, AionDiagnostic> {
    val.as_object()
        .ok_or_else(|| b2_diag("B2_EXPECTED_OBJECT", node_id, ctx, "provide_json_object"))
}

fn b2_req<'a>(
    obj: &'a serde_json::Map<String, serde_json::Value>,
    key: &str,
    node_id: &str,
) -> Result<&'a serde_json::Value, AionDiagnostic> {
    obj.get(key)
        .ok_or_else(|| b2_diag("B2_MISSING_FIELD", node_id, key, "add_missing_b2_field"))
}

fn b2_req_str(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    node_id: &str,
) -> Result<String, AionDiagnostic> {
    b2_req(obj, key, node_id)?
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| b2_diag("B2_INVALID_FIELD", node_id, key, "provide_string_field"))
}

fn b2_opt_str(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    node_id: &str,
) -> Result<Option<String>, AionDiagnostic> {
    match obj.get(key) {
        None => Ok(None),
        Some(v) => v
            .as_str()
            .map(|s| Some(s.to_string()))
            .ok_or_else(|| b2_diag("B2_INVALID_FIELD", node_id, key, "provide_string_field")),
    }
}

fn b2_req_bool(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    node_id: &str,
) -> Result<bool, AionDiagnostic> {
    b2_req(obj, key, node_id)?
        .as_bool()
        .ok_or_else(|| b2_diag("B2_INVALID_FIELD", node_id, key, "provide_bool_field"))
}

fn b2_req_u64(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    node_id: &str,
) -> Result<u64, AionDiagnostic> {
    b2_req(obj, key, node_id)?
        .as_u64()
        .ok_or_else(|| b2_diag("B2_INVALID_FIELD", node_id, key, "provide_u64_field"))
}

fn b2_req_u32(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    node_id: &str,
) -> Result<u32, AionDiagnostic> {
    let v = b2_req_u64(obj, key, node_id)?;
    u32::try_from(v).map_err(|_| b2_diag("B2_INVALID_FIELD", node_id, key, "value_out_of_u32_range"))
}

fn b2_opt_u32(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    node_id: &str,
) -> Result<Option<u32>, AionDiagnostic> {
    match obj.get(key) {
        None => Ok(None),
        Some(v) => {
            let n = v
                .as_u64()
                .ok_or_else(|| b2_diag("B2_INVALID_FIELD", node_id, key, "provide_u32_field"))?;
            u32::try_from(n)
                .map(Some)
                .map_err(|_| b2_diag("B2_INVALID_FIELD", node_id, key, "value_out_of_u32_range"))
        }
    }
}

fn b2_req_i64(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    node_id: &str,
) -> Result<i64, AionDiagnostic> {
    b2_req(obj, key, node_id)?
        .as_i64()
        .ok_or_else(|| b2_diag("B2_INVALID_FIELD", node_id, key, "provide_i64_field"))
}

fn b2_req_array<'a>(
    obj: &'a serde_json::Map<String, serde_json::Value>,
    key: &str,
    node_id: &str,
) -> Result<&'a [serde_json::Value], AionDiagnostic> {
    b2_req(obj, key, node_id)?
        .as_array()
        .map(Vec::as_slice)
        .ok_or_else(|| b2_diag("B2_INVALID_FIELD", node_id, key, "provide_array_field"))
}

fn b2_req_str_array(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    node_id: &str,
) -> Result<Vec<String>, AionDiagnostic> {
    let arr = b2_req_array(obj, key, node_id)?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item
            .as_str()
            .ok_or_else(|| b2_diag("B2_INVALID_FIELD", node_id, key, "provide_string_array"))?;
        out.push(s.to_string());
    }
    Ok(out)
}

fn b2_check_depth(depth: usize, node_id: &str) -> Result<(), AionDiagnostic> {
    if depth > MAX_B2_DECODE_DEPTH {
        return Err(b2_diag(
            "B2_DEPTH_EXCEEDED",
            node_id,
            "max_depth",
            "reduce_ast_nesting_depth",
        ));
    }
    Ok(())
}

fn is_valid_type_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_alphabetic() && first != '_' {
        return false;
    }
    if s.ends_with('.') || s.contains("..") {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
}

fn split_top_level_comma<'a>(
    s: &'a str,
    node_id: &str,
    full: &str,
) -> Result<(&'a str, &'a str), AionDiagnostic> {
    let mut depth: usize = 0;
    let mut split_at: Option<usize> = None;
    for (idx, ch) in s.char_indices() {
        match ch {
            '<' => depth += 1,
            '>' => {
                if depth == 0 {
                    return Err(b2_diag("B2_INVALID_TYPE", node_id, full, "fix_angle_brackets"));
                }
                depth -= 1;
            }
            ',' if depth == 0 => {
                if split_at.is_some() {
                    return Err(b2_diag("B2_INVALID_TYPE", node_id, full, "expected_single_comma"));
                }
                split_at = Some(idx);
            }
            _ => {}
        }
    }
    if depth != 0 {
        return Err(b2_diag("B2_INVALID_TYPE", node_id, full, "fix_angle_brackets"));
    }
    let idx = split_at
        .ok_or_else(|| b2_diag("B2_INVALID_TYPE", node_id, full, "expected_comma_separator"))?;
    Ok((&s[..idx], &s[idx + 1..]))
}

fn decode_type_str(s: &str, node_id: &str, depth: usize) -> Result<Type, AionDiagnostic> {
    b2_check_depth(depth, node_id)?;
    match s {
        "u8" => Ok(Type::U8),
        "u16" => Ok(Type::U16),
        "u32" => Ok(Type::U32),
        "u64" => Ok(Type::U64),
        "i8" => Ok(Type::I8),
        "i16" => Ok(Type::I16),
        "i32" => Ok(Type::I32),
        "i64" => Ok(Type::I64),
        "f16" => Ok(Type::F16),
        "bf16" => Ok(Type::Bf16),
        "f32" => Ok(Type::F32),
        "f64" => Ok(Type::F64),
        "bool" => Ok(Type::Bool),
        "unit" => Ok(Type::Unit),
        _ => {
            if let Some(inner) = s.strip_prefix("Array<").and_then(|r| r.strip_suffix('>')) {
                let (elem_s, len_s) = split_top_level_comma(inner, node_id, s)?;
                let elem = decode_type_str(elem_s, node_id, depth + 1)?;
                if len_s.is_empty() || !len_s.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(b2_diag("B2_INVALID_TYPE", node_id, s, "use_canonical_array_len"));
                }
                let len = len_s
                    .parse::<u32>()
                    .map_err(|_| b2_diag("B2_INVALID_TYPE", node_id, s, "use_valid_u32_len"))?;
                return Ok(Type::Array {
                    elem: Box::new(elem),
                    len,
                });
            }
            if let Some(inner) = s.strip_prefix("Slice<").and_then(|r| r.strip_suffix('>')) {
                let elem = decode_type_str(inner, node_id, depth + 1)?;
                return Ok(Type::Slice {
                    elem: Box::new(elem),
                });
            }
            if let Some(inner) = s.strip_prefix("SliceMut<").and_then(|r| r.strip_suffix('>')) {
                let elem = decode_type_str(inner, node_id, depth + 1)?;
                return Ok(Type::SliceMut {
                    elem: Box::new(elem),
                });
            }
            if let Some(inner) = s.strip_prefix("Vec<").and_then(|r| r.strip_suffix('>')) {
                let (elem_s, lanes_s) = split_top_level_comma(inner, node_id, s)?;
                let elem = decode_type_str(elem_s, node_id, depth + 1)?;
                if lanes_s.is_empty() || !lanes_s.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(b2_diag("B2_INVALID_TYPE", node_id, s, "use_canonical_vec_lanes"));
                }
                let lanes = lanes_s
                    .parse::<u32>()
                    .map_err(|_| b2_diag("B2_INVALID_TYPE", node_id, s, "use_valid_u32_lanes"))?;
                return Ok(Type::Vec {
                    elem: Box::new(elem),
                    lanes,
                });
            }
            if is_valid_type_ident(s) {
                Ok(Type::Named(s.to_string()))
            } else {
                Err(b2_diag("B2_INVALID_TYPE", node_id, s, "use_valid_type_name"))
            }
        }
    }
}

fn b2_req_type(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    node_id: &str,
    depth: usize,
) -> Result<Type, AionDiagnostic> {
    let s = b2_req_str(obj, key, node_id)?;
    decode_type_str(&s, node_id, depth)
}

fn b2_opt_type(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    node_id: &str,
    depth: usize,
) -> Result<Option<Type>, AionDiagnostic> {
    match obj.get(key) {
        None => Ok(None),
        Some(v) => {
            let s = v
                .as_str()
                .ok_or_else(|| b2_diag("B2_INVALID_TYPE", node_id, key, "provide_type_string"))?;
            Ok(Some(decode_type_str(s, node_id, depth)?))
        }
    }
}

fn decode_param_b2(val: &serde_json::Value, node_id: &str) -> Result<Param, AionDiagnostic> {
    let obj = b2_obj(val, node_id, "param")?;
    Ok(Param {
        name: b2_req_str(obj, "n", node_id)?,
        ty: b2_req_type(obj, "t", node_id, 0)?,
    })
}

fn decode_params_b2(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    node_id: &str,
) -> Result<Vec<Param>, AionDiagnostic> {
    let arr = b2_req_array(obj, key, node_id)?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        out.push(decode_param_b2(item, node_id)?);
    }
    Ok(out)
}

fn decode_provenance_b2(
    obj: &serde_json::Map<String, serde_json::Value>,
    node_id: &str,
) -> Result<Provenance, AionDiagnostic> {
    let pr = b2_obj(b2_req(obj, "pr", node_id)?, node_id, "pr")?;
    Ok(Provenance {
        author: b2_req_str(pr, "a", node_id)?,
        epoch: b2_req_u32(pr, "e", node_id)?,
        tool: b2_req_str(pr, "t", node_id)?,
    })
}

fn decode_scalar_b2(val: &serde_json::Value, node_id: &str) -> Result<ScalarLit, AionDiagnostic> {
    let obj = b2_obj(val, node_id, "scalar")?;
    let tag = b2_req_str(obj, "t", node_id)?;
    match tag.as_str() {
        "u8" => {
            let v = b2_req_u64(obj, "v", node_id)?;
            u8::try_from(v)
                .map(ScalarLit::U8)
                .map_err(|_| b2_diag("B2_INVALID_SCALAR", node_id, "u8", "value_out_of_u8_range"))
        }
        "u16" => {
            let v = b2_req_u64(obj, "v", node_id)?;
            u16::try_from(v)
                .map(ScalarLit::U16)
                .map_err(|_| b2_diag("B2_INVALID_SCALAR", node_id, "u16", "value_out_of_u16_range"))
        }
        "u32" => {
            let v = b2_req_u64(obj, "v", node_id)?;
            u32::try_from(v)
                .map(ScalarLit::U32)
                .map_err(|_| b2_diag("B2_INVALID_SCALAR", node_id, "u32", "value_out_of_u32_range"))
        }
        "u64" => Ok(ScalarLit::U64(b2_req_u64(obj, "v", node_id)?)),
        "i8" => {
            let v = b2_req_i64(obj, "v", node_id)?;
            i8::try_from(v)
                .map(ScalarLit::I8)
                .map_err(|_| b2_diag("B2_INVALID_SCALAR", node_id, "i8", "value_out_of_i8_range"))
        }
        "i16" => {
            let v = b2_req_i64(obj, "v", node_id)?;
            i16::try_from(v)
                .map(ScalarLit::I16)
                .map_err(|_| b2_diag("B2_INVALID_SCALAR", node_id, "i16", "value_out_of_i16_range"))
        }
        "i32" => {
            let v = b2_req_i64(obj, "v", node_id)?;
            i32::try_from(v)
                .map(ScalarLit::I32)
                .map_err(|_| b2_diag("B2_INVALID_SCALAR", node_id, "i32", "value_out_of_i32_range"))
        }
        "i64" => Ok(ScalarLit::I64(b2_req_i64(obj, "v", node_id)?)),
        "f32" => {
            let bits = b2_req_u64(obj, "b", node_id)?;
            u32::try_from(bits)
                .map(ScalarLit::F32Bits)
                .map_err(|_| b2_diag("B2_INVALID_SCALAR", node_id, "f32", "bits_out_of_u32_range"))
        }
        "f64" => Ok(ScalarLit::F64Bits(b2_req_u64(obj, "b", node_id)?)),
        "bool" => Ok(ScalarLit::Bool(b2_req_bool(obj, "v", node_id)?)),
        other => Err(b2_diag(
            "B2_UNKNOWN_SCALAR_TAG",
            node_id,
            other,
            "use_valid_scalar_tag",
        )),
    }
}

fn decode_pattern_b2(
    val: &serde_json::Value,
    node_id: &str,
    depth: usize,
) -> Result<Pattern, AionDiagnostic> {
    b2_check_depth(depth, node_id)?;
    let obj = b2_obj(val, node_id, "pattern")?;
    let kind = b2_req_str(obj, "k", node_id)?;
    match kind.as_str() {
        "W" => Ok(Pattern::Wild),
        "B" => Ok(Pattern::Bind(b2_req_str(obj, "n", node_id)?)),
        "Lt" => Ok(Pattern::Lit(decode_scalar_b2(
            b2_req(obj, "l", node_id)?,
            node_id,
        )?)),
        "En" => {
            let payload = match obj.get("p") {
                None => None,
                Some(p) => Some(Box::new(decode_pattern_b2(p, node_id, depth + 1)?)),
            };
            Ok(Pattern::Enum {
                enum_id: b2_req_str(obj, "id", node_id)?,
                variant: b2_req_str(obj, "v", node_id)?,
                payload,
            })
        }
        other => Err(b2_diag(
            "B2_UNKNOWN_PATTERN_TAG",
            node_id,
            other,
            "use_valid_pattern_tag",
        )),
    }
}

fn decode_expr_array(
    arr: &[serde_json::Value],
    node_id: &str,
    depth: usize,
) -> Result<Vec<Expr>, AionDiagnostic> {
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        out.push(decode_expr_b2(item, node_id, depth)?);
    }
    Ok(out)
}

fn b2_opt_expr(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    node_id: &str,
    depth: usize,
) -> Result<Option<Box<Expr>>, AionDiagnostic> {
    match obj.get(key) {
        None => Ok(None),
        Some(v) => Ok(Some(Box::new(decode_expr_b2(v, node_id, depth)?))),
    }
}

fn decode_expr_b2(
    val: &serde_json::Value,
    node_id: &str,
    depth: usize,
) -> Result<Expr, AionDiagnostic> {
    b2_check_depth(depth, node_id)?;
    let obj = b2_obj(val, node_id, "expr")?;
    let kind = b2_req_str(obj, "k", node_id)?;
    let next = depth + 1;
    match kind.as_str() {
        "U" => Ok(Expr::Unit),
        "R" => Ok(Expr::Ref(b2_req_str(obj, "n", node_id)?)),
        "Lt" => Ok(Expr::Lit(decode_scalar_b2(
            b2_req(obj, "l", node_id)?,
            node_id,
        )?)),
        "Bl" => {
            let arr = b2_req_array(obj, "v", node_id)?;
            let mut bytes = Vec::with_capacity(arr.len());
            for item in arr {
                let n = item
                    .as_u64()
                    .ok_or_else(|| b2_diag("B2_INVALID_FIELD", node_id, "Bl.v", "provide_byte_array"))?;
                let b = u8::try_from(n)
                    .map_err(|_| b2_diag("B2_INVALID_FIELD", node_id, "Bl.v", "byte_out_of_range"))?;
                bytes.push(b);
            }
            Ok(Expr::ByteLit(bytes))
        }
        "Ar" => {
            let elem = b2_req_type(obj, "t", node_id, next)?;
            let len = b2_req_u32(obj, "n", node_id)?;
            let elems = decode_expr_array(b2_req_array(obj, "es", node_id)?, node_id, next)?;
            Ok(Expr::ArrayLit { elem, len, elems })
        }
        "C" => {
            let callee = b2_req_str(obj, "f", node_id)?;
            let args = decode_expr_array(b2_req_array(obj, "as", node_id)?, node_id, next)?;
            let ret_type = b2_opt_type(obj, "rt", node_id, next)?;
            Ok(Expr::Call {
                callee,
                args,
                ret_type,
            })
        }
        "Sv" => {
            // Disambiguate SimdLaneOp (`op`/`l`/`as`) vs SliceView (`b`/`o`/`n`/`m`).
            if obj.contains_key("op") {
                let op = b2_req_str(obj, "op", node_id)?;
                let elem_type = b2_req_type(obj, "t", node_id, next)?;
                let lanes = b2_req_u32(obj, "l", node_id)?;
                let args = decode_expr_array(b2_req_array(obj, "as", node_id)?, node_id, next)?;
                let rounding = b2_opt_str(obj, "rn", node_id)?;
                let overflow = b2_opt_str(obj, "ov", node_id)?;
                Ok(Expr::SimdLaneOp {
                    op,
                    elem_type,
                    lanes,
                    args,
                    rounding,
                    overflow,
                })
            } else if obj.contains_key("b")
                && obj.contains_key("o")
                && obj.contains_key("n")
                && obj.contains_key("m")
            {
                let base = Box::new(decode_expr_b2(b2_req(obj, "b", node_id)?, node_id, next)?);
                let offset = Box::new(decode_expr_b2(b2_req(obj, "o", node_id)?, node_id, next)?);
                let len = Box::new(decode_expr_b2(b2_req(obj, "n", node_id)?, node_id, next)?);
                let is_mut = b2_req_bool(obj, "m", node_id)?;
                let elem_type = b2_opt_type(obj, "t", node_id, next)?;
                Ok(Expr::SliceView {
                    base,
                    offset,
                    len,
                    is_mut,
                    elem_type,
                })
            } else {
                Err(b2_diag(
                    "B2_AMBIGUOUS_SV",
                    node_id,
                    "Sv",
                    "provide_slice_view_or_simd_op_fields",
                ))
            }
        }
        "Al" => {
            let op = b2_req_str(obj, "op", node_id)?;
            let ty = b2_req_type(obj, "t", node_id, next)?;
            let args = decode_expr_array(b2_req_array(obj, "as", node_id)?, node_id, next)?;
            let overflow = b2_opt_str(obj, "ov", node_id)?;
            let rounding = b2_opt_str(obj, "rn", node_id)?;
            Ok(Expr::ScalarAlu {
                op,
                ty,
                args,
                overflow,
                rounding,
            })
        }
        "If" => {
            let cond = Box::new(decode_expr_b2(b2_req(obj, "c", node_id)?, node_id, next)?);
            let then_branch = Box::new(decode_expr_b2(b2_req(obj, "th", node_id)?, node_id, next)?);
            let else_branch = b2_opt_expr(obj, "el", node_id, next)?;
            Ok(Expr::If {
                cond,
                then_branch,
                else_branch,
            })
        }
        "L" => {
            let name = b2_req_str(obj, "n", node_id)?;
            let is_mut = b2_req_bool(obj, "m", node_id)?;
            let ty = b2_req_type(obj, "t", node_id, next)?;
            let val = Box::new(decode_expr_b2(b2_req(obj, "v", node_id)?, node_id, next)?);
            let body = Box::new(decode_expr_b2(b2_req(obj, "b", node_id)?, node_id, next)?);
            Ok(Expr::Let {
                name,
                is_mut,
                ty,
                val,
                body,
            })
        }
        "Rt" => Ok(Expr::Return(Box::new(decode_expr_b2(
            b2_req(obj, "v", node_id)?,
            node_id,
            next,
        )?))),
        "Sq" => {
            let stmts = decode_expr_array(b2_req_array(obj, "ss", node_id)?, node_id, next)?;
            let tail = b2_opt_expr(obj, "tl", node_id, next)?;
            Ok(Expr::Seq { stmts, tail })
        }
        "Sl" => {
            let struct_id = b2_req_str(obj, "id", node_id)?;
            let arr = b2_req_array(obj, "fs", node_id)?;
            let mut fields = Vec::with_capacity(arr.len());
            for item in arr {
                let pair = item.as_array().ok_or_else(|| {
                    b2_diag("B2_INVALID_FIELD", node_id, "Sl.fs", "provide_field_pair_array")
                })?;
                if pair.len() != 2 {
                    return Err(b2_diag(
                        "B2_INVALID_FIELD",
                        node_id,
                        "Sl.fs",
                        "expected_two_element_field_pair",
                    ));
                }
                let fname = pair[0].as_str().ok_or_else(|| {
                    b2_diag("B2_INVALID_FIELD", node_id, "Sl.fs", "provide_field_name_string")
                })?;
                let fval = decode_expr_b2(&pair[1], node_id, next)?;
                fields.push((fname.to_string(), fval));
            }
            Ok(Expr::StructLit { struct_id, fields })
        }
        "Fd" => Ok(Expr::Field {
            base: Box::new(decode_expr_b2(b2_req(obj, "b", node_id)?, node_id, next)?),
            name: b2_req_str(obj, "n", node_id)?,
        }),
        "El" => Ok(Expr::EnumLit {
            enum_id: b2_req_str(obj, "id", node_id)?,
            variant: b2_req_str(obj, "v", node_id)?,
            payload: b2_opt_expr(obj, "p", node_id, next)?,
        }),
        "X" => {
            let scrutinee = Box::new(decode_expr_b2(b2_req(obj, "s", node_id)?, node_id, next)?);
            let arr = b2_req_array(obj, "as", node_id)?;
            let mut arms = Vec::with_capacity(arr.len());
            for item in arr {
                let arm_obj = b2_obj(item, node_id, "match_arm")?;
                let pat = decode_pattern_b2(b2_req(arm_obj, "p", node_id)?, node_id, next)?;
                let body = decode_expr_b2(b2_req(arm_obj, "b", node_id)?, node_id, next)?;
                arms.push(MatchArm { pat, body });
            }
            Ok(Expr::Match { scrutinee, arms })
        }
        "Ig" => Ok(Expr::IndexGet {
            base: Box::new(decode_expr_b2(b2_req(obj, "b", node_id)?, node_id, next)?),
            index: Box::new(decode_expr_b2(b2_req(obj, "i", node_id)?, node_id, next)?),
            elem_type: b2_req_type(obj, "t", node_id, next)?,
        }),
        "Sm" => Ok(Expr::SetMut {
            target: b2_req_str(obj, "tg", node_id)?,
            field: b2_opt_str(obj, "f", node_id)?,
            index: b2_opt_expr(obj, "i", node_id, next)?,
            val: Box::new(decode_expr_b2(b2_req(obj, "v", node_id)?, node_id, next)?),
            body: Box::new(decode_expr_b2(b2_req(obj, "b", node_id)?, node_id, next)?),
        }),
        "Fr" => Ok(Expr::ForRange {
            var: b2_req_str(obj, "vr", node_id)?,
            ty: b2_req_type(obj, "t", node_id, next)?,
            start: Box::new(decode_expr_b2(b2_req(obj, "st", node_id)?, node_id, next)?),
            end: Box::new(decode_expr_b2(b2_req(obj, "en", node_id)?, node_id, next)?),
            step: b2_opt_expr(obj, "sp", node_id, next)?,
            unroll: b2_opt_u32(obj, "un", node_id)?,
            invariant: b2_opt_expr(obj, "iv", node_id, next)?,
            decreases: b2_opt_expr(obj, "dc", node_id, next)?,
            body: Box::new(decode_expr_b2(b2_req(obj, "b", node_id)?, node_id, next)?),
        }),
        "Wh" => Ok(Expr::While {
            max_iters: b2_req_u32(obj, "mi", node_id)?,
            invariant: b2_opt_expr(obj, "iv", node_id, next)?,
            decreases: Box::new(decode_expr_b2(b2_req(obj, "dc", node_id)?, node_id, next)?),
            cond: Box::new(decode_expr_b2(b2_req(obj, "c", node_id)?, node_id, next)?),
            body: Box::new(decode_expr_b2(b2_req(obj, "b", node_id)?, node_id, next)?),
        }),
        "Br" => Ok(Expr::Break),
        "Co" => Ok(Expr::Continue),
        "As" => Ok(Expr::Assert(Box::new(decode_expr_b2(
            b2_req(obj, "e", node_id)?,
            node_id,
            next,
        )?))),
        "Ur" => Ok(Expr::Unreachable),
        other => Err(b2_diag(
            "B2_UNKNOWN_EXPR_TAG",
            node_id,
            other,
            "use_valid_expr_tag",
        )),
    }
}

/// Exact bijection inverse of `encode_b2_obj`: decode a compact `B2-obj` JSON object into a `TopNode`.
pub fn decode_b2_obj(val: &serde_json::Value) -> Result<TopNode, AionDiagnostic> {
    let obj = b2_obj(val, "", "top_node")?;
    let kind = b2_req_str(obj, "k", "")?;
    let id = b2_req_str(obj, "i", "")?;
    let lang_epoch = b2_req_u32(obj, "e", &id)?;
    let intent = b2_req_str(obj, "in", &id)?;
    let provenance = decode_provenance_b2(obj, &id)?;
    let effects = b2_req_str_array(obj, "ef", &id)?;

    match kind.as_str() {
        "Fn" => {
            let fp = b2_req_str(obj, "fp", &id)?;
            let max_depth = b2_opt_u32(obj, "md", &id)?;
            let inputs = decode_params_b2(obj, "ps", &id)?;
            let output = decode_param_b2(b2_req(obj, "o", &id)?, &id)?;
            let requires = match obj.get("req") {
                None => Vec::new(),
                Some(v) => {
                    let arr = v.as_array().ok_or_else(|| {
                        b2_diag("B2_INVALID_FIELD", &id, "req", "provide_expr_array")
                    })?;
                    decode_expr_array(arr, &id, 0)?
                }
            };
            let ensures = match obj.get("ens") {
                None => Vec::new(),
                Some(v) => {
                    let arr = v.as_array().ok_or_else(|| {
                        b2_diag("B2_INVALID_FIELD", &id, "ens", "provide_expr_array")
                    })?;
                    decode_expr_array(arr, &id, 0)?
                }
            };
            let scalar_oracle = match obj.get("or") {
                None => None,
                Some(v) => Some(decode_expr_b2(v, &id, 0)?),
            };
            let body = decode_expr_b2(b2_req(obj, "b", &id)?, &id, 0)?;
            Ok(TopNode::Fn(FnNode {
                lang_epoch,
                id,
                intent,
                provenance,
                effects,
                fp,
                max_depth,
                inputs,
                output,
                requires,
                ensures,
                scalar_oracle,
                body,
            }))
        }
        "Ext" => {
            if let Some(df) = obj.get("df") {
                if !df.is_null() {
                    return Err(b2_diag("B2_INVALID_FIELD", &id, "df", "expected_null_df"));
                }
            }
            let abi = b2_req_str(obj, "ab", &id)?;
            let lib_id = b2_req_str(obj, "li", &id)?;
            let semver = b2_req_str(obj, "sv", &id)?;
            let symbol = b2_req_str(obj, "sy", &id)?;
            let trampoline = b2_req_str(obj, "tr", &id)?;
            let mxcsr_guard = b2_req_bool(obj, "mx", &id)?;
            let vzeroupper = b2_req_bool(obj, "vz", &id)?;
            let inputs = decode_params_b2(obj, "ps", &id)?;
            let output = decode_param_b2(b2_req(obj, "o", &id)?, &id)?;
            Ok(TopNode::ExternCpp(ExternCppNode {
                lang_epoch,
                id,
                intent,
                provenance,
                effects,
                abi,
                lib_id,
                semver,
                symbol,
                trampoline,
                mxcsr_guard,
                vzeroupper,
                inputs,
                output,
            }))
        }
        "St" => {
            let align = b2_req_u32(obj, "al", &id)?;
            let fields = decode_params_b2(obj, "fs", &id)?;
            Ok(TopNode::Struct(StructDecl {
                lang_epoch,
                id,
                intent,
                provenance,
                effects,
                align,
                fields,
            }))
        }
        "En" => {
            let tag_type = b2_req_type(obj, "tt", &id, 0)?;
            let exhaustive = b2_req_bool(obj, "ex", &id)?;
            let vs_arr = b2_req_array(obj, "vs", &id)?;
            let mut variants = Vec::with_capacity(vs_arr.len());
            for item in vs_arr {
                let vobj = b2_obj(item, &id, "enum_variant")?;
                variants.push(EnumVariant {
                    name: b2_req_str(vobj, "n", &id)?,
                    tag: b2_req_i64(vobj, "tg", &id)?,
                    payload: b2_opt_type(vobj, "pl", &id, 0)?,
                });
            }
            Ok(TopNode::Enum(EnumDecl {
                lang_epoch,
                id,
                intent,
                provenance,
                effects,
                tag_type,
                exhaustive,
                variants,
            }))
        }
        other => Err(b2_diag(
            "B2_UNKNOWN_NODE_TAG",
            &id,
            other,
            "use_fn_ext_st_or_en",
        )),
    }
}

fn encode_pattern_b2(pat: &Pattern) -> serde_json::Value {
    match pat {
        Pattern::Wild => serde_json::json!({"k": "W"}),
        Pattern::Bind(name) => serde_json::json!({"k": "B", "n": name}),
        Pattern::Lit(lit) => serde_json::json!({"k": "Lt", "l": encode_scalar_b2(lit)}),
        Pattern::Enum {
            enum_id,
            variant,
            payload,
        } => {
            let mut m = serde_json::Map::new();
            m.insert("k".to_string(), serde_json::json!("En"));
            m.insert("id".to_string(), serde_json::json!(enum_id));
            m.insert("v".to_string(), serde_json::json!(variant));
            if let Some(p) = payload {
                m.insert("p".to_string(), encode_pattern_b2(p));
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
            for req in &f.requires {
                collect_callees(req, &mut callees);
            }
            for ens in &f.ensures {
                collect_callees(ens, &mut callees);
            }
            if let Some(oracle) = &f.scalar_oracle {
                collect_callees(oracle, &mut callees);
            }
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
        Expr::Unit | Expr::Ref(_) | Expr::Lit(_) | Expr::ByteLit(_) | Expr::Break | Expr::Continue | Expr::Unreachable => {}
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
        Expr::ScalarAlu { args, .. } | Expr::SimdLaneOp { args, .. } => {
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
        Expr::Return(v) | Expr::Assert(v) => collect_callees(v, out),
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
        Expr::Field { base, .. } => collect_callees(base, out),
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
        Expr::SetMut {
            index, val, body, ..
        } => {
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
            if let Some(sp) = step {
                collect_callees(sp, out);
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
