// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//! `aion-ir`: Canonical `C1t_cc` `.aion` AST, 4-way `BLAKE3-256` hashing, `B2-obj` codec & `.aib`.

pub mod cbor;
mod format;
mod hash;
mod parser;

use serde::{Deserialize, Serialize};

pub use format::{format_aion_module, format_aion_node};
pub use hash::{compute_node_hashes, encode_b2_obj, verify_effect_lattice, verify_specialist_lock};
pub use parser::parse_aion_module;

pub const LANG_EPOCH: u32 = 1;
pub const MAX_AST_DEPTH: usize = 64;
pub const MAX_BYTE_LIT_LEN: usize = 4096;

const MAX_DIAG_JSON_BYTES: usize = 250;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AionDiagnostic {
    pub error_code: String,
    pub node_id: String,
    pub violated_clause_idx: i32,
    pub minimal_counterexample_inputs: serde_json::Value,
    pub suggested_ast_repair_op: String,
}

impl AionDiagnostic {
    /// Serialize this diagnostic as valid UTF-8 JSON guaranteed to be `<= 250` bytes.
    pub fn to_json_capped(&self) -> String {
        if let Ok(s) = serde_json::to_string(self) {
            if s.len() <= MAX_DIAG_JSON_BYTES {
                return s;
            }
        }

        let mut capped = self.clone();
        capped.minimal_counterexample_inputs = serde_json::Value::Null;
        if let Ok(s) = serde_json::to_string(&capped) {
            if s.len() <= MAX_DIAG_JSON_BYTES {
                return s;
            }
        }

        // Progressively truncate string fields on UTF-8 char boundaries until valid JSON fits.
        for limit in [64usize, 32, 16, 8, 4, 0] {
            capped.suggested_ast_repair_op = truncate_utf8(&self.suggested_ast_repair_op, limit);
            if let Ok(s) = serde_json::to_string(&capped) {
                if s.len() <= MAX_DIAG_JSON_BYTES {
                    return s;
                }
            }
            capped.node_id = truncate_utf8(&self.node_id, limit);
            if let Ok(s) = serde_json::to_string(&capped) {
                if s.len() <= MAX_DIAG_JSON_BYTES {
                    return s;
                }
            }
            capped.error_code = truncate_utf8(&self.error_code, limit);
            if let Ok(s) = serde_json::to_string(&capped) {
                if s.len() <= MAX_DIAG_JSON_BYTES {
                    return s;
                }
            }
        }

        // Guaranteed fallback (~123 bytes max even for i32::MIN).
        serde_json::to_string(&AionDiagnostic {
            error_code: String::new(),
            node_id: String::new(),
            violated_clause_idx: self.violated_clause_idx,
            minimal_counterexample_inputs: serde_json::Value::Null,
            suggested_ast_repair_op: String::new(),
        })
        .unwrap_or_else(|_| {
            "{\"error_code\":\"TRUNCATED\",\"node_id\":\"\",\"violated_clause_idx\":-1,\"minimal_counterexample_inputs\":null,\"suggested_ast_repair_op\":\"\"}".to_string()
        })
    }
}

fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = 0;
    for (idx, ch) in s.char_indices() {
        let next = idx + ch.len_utf8();
        if next > max_bytes {
            break;
        }
        end = next;
    }
    s[..end].to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeHashes {
    pub contract_hash: String,
    pub oracle_hash: String,
    pub body_hash: String,
    pub policy_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Param {
    pub name: String,
    pub ty: Type,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Provenance {
    pub author: String,
    pub epoch: u32,
    pub tool: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Type {
    U8,
    U16,
    U32,
    U64,
    I8,
    I16,
    I32,
    I64,
    F16,
    Bf16,
    F32,
    F64,
    Bool,
    Unit,
    Named(String),
    Array { elem: Box<Type>, len: u32 },
    Slice { elem: Box<Type> },
    SliceMut { elem: Box<Type> },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScalarLit {
    U8(u8),
    U16(u16),
    U32(u32),
    U64(u64),
    I8(i8),
    I16(i16),
    I32(i32),
    I64(i64),
    F32Bits(u32),
    F64Bits(u64),
    Bool(bool),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Expr {
    Unit,
    Ref(String),
    Lit(ScalarLit),
    ByteLit(Vec<u8>),
    ArrayLit {
        elem: Type,
        len: u32,
        elems: Vec<Expr>,
    },
    Call {
        callee: String,
        args: Vec<Expr>,
        ret_type: Option<Type>,
    },
    SliceView {
        base: Box<Expr>,
        offset: Box<Expr>,
        len: Box<Expr>,
        is_mut: bool,
        elem_type: Option<Type>,
    },
    ScalarAlu {
        op: String,
        ty: Type,
        args: Vec<Expr>,
        overflow: Option<String>,
        rounding: Option<String>,
    },
    If {
        cond: Box<Expr>,
        then_branch: Box<Expr>,
        else_branch: Option<Box<Expr>>,
    },
    Let {
        name: String,
        is_mut: bool,
        ty: Type,
        val: Box<Expr>,
        body: Box<Expr>,
    },
    Return(Box<Expr>),
    Seq {
        stmts: Vec<Expr>,
        tail: Option<Box<Expr>>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FnNode {
    pub lang_epoch: u32,
    pub id: String,
    pub intent: String,
    pub provenance: Provenance,
    pub effects: Vec<String>,
    pub fp: String,
    pub inputs: Vec<Param>,
    pub output: Param,
    pub body: Expr,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternCppNode {
    pub lang_epoch: u32,
    pub id: String,
    pub intent: String,
    pub provenance: Provenance,
    pub effects: Vec<String>,
    pub abi: String,
    pub lib_id: String,
    pub semver: String,
    pub symbol: String,
    pub trampoline: String,
    pub mxcsr_guard: bool,
    pub vzeroupper: bool,
    pub inputs: Vec<Param>,
    pub output: Param,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TopNode {
    Fn(FnNode),
    ExternCpp(ExternCppNode),
}

impl TopNode {
    pub fn id(&self) -> &str {
        match self {
            TopNode::Fn(f) => &f.id,
            TopNode::ExternCpp(e) => &e.id,
        }
    }

    pub fn effects(&self) -> &[String] {
        match self {
            TopNode::Fn(f) => &f.effects,
            TopNode::ExternCpp(e) => &e.effects,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cbor::CborValue;

    const HELLO_MODULE: &str = "\
@epoch(1)
@intent(\"Return Hello, world! as 14 UTF-8 bytes\")
@provenance(human,1,aion.init)
@effects(pure)
@fp(strict)
fn demo.hello_world()->out:Array<u8,14>{
  b\"Hello, world!\\n\"
}

@epoch(1)
@intent(\"Write UTF-8 byte slice to stdout via C ABI\")
@provenance(architect,1,aion.init)
@effects(ffi.external)
extern \"AionAbiV1\" lib(aion_std_io,\"^1.0.0\") sym(\"aion_write_stdout\") trampoline(noexcept_catch_status) fn io.write_stdout(msg:Slice<u8>)->rc:i32;

@epoch(1)
@intent(\"Print Hello, world! via explicit ffi.external\")
@provenance(human,1,aion.init)
@effects(ffi.external)
@fp(strict)
fn demo.main()->rc:i32{
  let msg:Array<u8,14>=demo.hello_world();
  let view:Slice<u8>=slice(msg,u32(0),u32(14),mut=false):u8;
  return io.write_stdout(view);
}
";

    #[test]
    fn hello_world_parse_format_idempotent() {
        let nodes = parse_aion_module(HELLO_MODULE).expect("hello module parses");
        assert_eq!(nodes.len(), 3);
        let formatted = format_aion_module(&nodes);
        assert_eq!(formatted, HELLO_MODULE);
        let reparsed = parse_aion_module(&formatted).expect("formatted module reparses");
        assert_eq!(reparsed, nodes);
        assert_eq!(format_aion_module(&reparsed), formatted);
        assert!(!formatted.contains('\t'));
        assert!(!formatted.contains('\r'));
        assert!(formatted.ends_with('\n'));
    }

    #[test]
    fn rejects_tabs_crlf_and_bom() {
        let with_tab = HELLO_MODULE.replace("  b", "\tb");
        assert_eq!(
            parse_aion_module(&with_tab).unwrap_err().error_code,
            "INVALID_WHITESPACE_TAB"
        );

        let with_crlf = HELLO_MODULE.replace('\n', "\r\n");
        assert_eq!(
            parse_aion_module(&with_crlf).unwrap_err().error_code,
            "INVALID_WHITESPACE_CRLF"
        );

        let with_bom = format!("\u{FEFF}{HELLO_MODULE}");
        assert_eq!(
            parse_aion_module(&with_bom).unwrap_err().error_code,
            "INVALID_BOM"
        );
    }

    #[test]
    fn rejects_noncanonical_bytelit_escapes_and_oversized() {
        let make = |lit: &str| {
            format!(
                "@epoch(1)\n@intent(\"t\")\n@provenance(human,1,t)\n@effects(pure)\n@fp(strict)\nfn t.f()->o:Array<u8,1>{{\n  b\"{lit}\"\n}}\n"
            )
        };
        for bad in ["\\x0a", "\\x0d", "\\x09", "\\x41", "\\xFF", "\n"] {
            assert!(
                parse_aion_module(&make(bad)).is_err(),
                "expected rejection for ByteLit escape {bad:?}"
            );
        }
        // Valid canonical non-ASCII hex escape round-trips.
        let ok_hex = make("\\x00\\xff\\n\\r\\t\\\"\\\\");
        let parsed = parse_aion_module(&ok_hex).expect("canonical hex escapes parse");
        assert_eq!(format_aion_module(&parsed), ok_hex);

        // Oversized ByteLit (> 4096 decoded bytes) is rejected.
        let too_long = "a".repeat(MAX_BYTE_LIT_LEN + 1);
        assert_eq!(
            parse_aion_module(&make(&too_long)).unwrap_err().error_code,
            "BYTELIT_TOO_LONG"
        );
    }

    #[test]
    fn rejects_excessive_ast_depth() {
        let opens = "(".repeat(MAX_AST_DEPTH + 5);
        let closes = ")".repeat(MAX_AST_DEPTH + 5);
        let src = format!(
            "@epoch(1)\n@intent(\"d\")\n@provenance(human,1,t)\n@effects(pure)\n@fp(strict)\nfn d.deep()->o:u32{{\n  {opens}u32(1){closes}\n}}\n"
        );
        assert_eq!(
            parse_aion_module(&src).unwrap_err().error_code,
            "AST_DEPTH_EXCEEDED"
        );
    }

    #[test]
    fn hashes_stable_when_intent_changes() {
        let nodes_a = parse_aion_module(HELLO_MODULE).unwrap();
        let mod_b = HELLO_MODULE.replace(
            "Return Hello, world! as 14 UTF-8 bytes",
            "Completely rewritten documentation string",
        );
        let nodes_b = parse_aion_module(&mod_b).unwrap();

        let ha = compute_node_hashes(&nodes_a[0]);
        let hb = compute_node_hashes(&nodes_b[0]);
        assert_eq!(ha, hb);
        assert_eq!(ha.contract_hash.len(), 64);
        assert_eq!(ha.oracle_hash.len(), 64);
        assert_eq!(ha.body_hash.len(), 64);
        assert_eq!(ha.policy_hash.len(), 64);
        assert!(verify_specialist_lock(&nodes_a[0], &nodes_b[0]).is_ok());
    }

    #[test]
    fn specialist_lock_rejects_contract_tampering() {
        let nodes = parse_aion_module(HELLO_MODULE).unwrap();

        // Mutating effects on FnNode must be rejected.
        let mut eff_tampered = nodes[0].clone();
        if let TopNode::Fn(f) = &mut eff_tampered {
            f.effects = vec!["io.fs".to_string()];
        }
        assert_eq!(
            verify_specialist_lock(&nodes[0], &eff_tampered)
                .unwrap_err()
                .error_code,
            "CONTRACT_HASH_MISMATCH"
        );

        // Mutating inputs on FnNode must be rejected.
        let mut input_tampered = nodes[0].clone();
        if let TopNode::Fn(f) = &mut input_tampered {
            f.inputs.push(Param {
                name: "x".to_string(),
                ty: Type::U32,
            });
        }
        assert_eq!(
            verify_specialist_lock(&nodes[0], &input_tampered)
                .unwrap_err()
                .error_code,
            "CONTRACT_HASH_MISMATCH"
        );

        // Mutating mxcsr_guard on ExternCppNode must be rejected.
        let mut mx_tampered = nodes[1].clone();
        if let TopNode::ExternCpp(e) = &mut mx_tampered {
            e.mxcsr_guard = false;
        }
        assert_eq!(
            verify_specialist_lock(&nodes[1], &mx_tampered)
                .unwrap_err()
                .error_code,
            "CONTRACT_HASH_MISMATCH"
        );

        // Mutating body only on FnNode MUST be allowed by specialist lock.
        let mut body_changed = nodes[0].clone();
        if let TopNode::Fn(f) = &mut body_changed {
            f.body = Expr::ByteLit(b"Goodbye world\n".to_vec());
        }
        assert!(verify_specialist_lock(&nodes[0], &body_changed).is_ok());
        assert_ne!(
            compute_node_hashes(&nodes[0]).body_hash,
            compute_node_hashes(&body_changed).body_hash
        );
    }

    #[test]
    fn effect_lattice_accepts_hello_and_rejects_pure_calling_ffi() {
        let ok_nodes = parse_aion_module(HELLO_MODULE).unwrap();
        assert!(verify_effect_lattice(&ok_nodes).is_ok());

        let bad_src = HELLO_MODULE.replace(
            "@intent(\"Print Hello, world! via explicit ffi.external\")\n@provenance(human,1,aion.init)\n@effects(ffi.external)",
            "@intent(\"Print Hello, world! via explicit ffi.external\")\n@provenance(human,1,aion.init)\n@effects(pure)",
        );
        let bad_nodes = parse_aion_module(&bad_src).unwrap();
        assert_eq!(
            verify_effect_lattice(&bad_nodes).unwrap_err().error_code,
            "EFFECT_VIOLATION"
        );
    }

    #[test]
    fn b2_obj_uses_compact_keys() {
        let nodes = parse_aion_module(HELLO_MODULE).unwrap();
        let fn_obj = encode_b2_obj(&nodes[0]);
        assert_eq!(fn_obj["k"], "Fn");
        assert_eq!(fn_obj["i"], "demo.hello_world");

        let ext_obj = encode_b2_obj(&nodes[1]);
        assert_eq!(ext_obj["k"], "Ext");
        assert_eq!(ext_obj["li"], "aion_std_io");
        assert_eq!(ext_obj["mx"], true);
        assert!(ext_obj.get("df").is_some());
    }

    #[test]
    fn cbor_map_keys_length_first_deterministic() {
        let m1 = CborValue::Map(vec![
            (CborValue::Text("bb".to_string()), CborValue::UInt(1)),
            (CborValue::Text("z".to_string()), CborValue::UInt(2)),
            (CborValue::Text("a".to_string()), CborValue::UInt(3)),
        ]);
        let m2 = CborValue::Map(vec![
            (CborValue::Text("z".to_string()), CborValue::UInt(2)),
            (CborValue::Text("a".to_string()), CborValue::UInt(3)),
            (CborValue::Text("bb".to_string()), CborValue::UInt(1)),
        ]);
        let e1 = m1.encode();
        let e2 = m2.encode();
        assert_eq!(e1, e2);
        // Expected order: "a" (0x61 0x61), "z" (0x61 0x7a), "bb" (0x62 0x62 0x62).
        assert_eq!(
            e1,
            vec![0xa3, 0x61, b'a', 0x03, 0x61, b'z', 0x02, 0x62, b'b', b'b', 0x01]
        );
    }

    #[test]
    fn diagnostic_to_json_capped_at_250_bytes() {
        let d = AionDiagnostic {
            error_code: "VERY_LONG_ERROR_CODE_".repeat(10),
            node_id: "module.submodule.node_name_".repeat(10),
            violated_clause_idx: 42,
            minimal_counterexample_inputs: serde_json::json!({
                "payload": "x".repeat(500),
                "nums": [1, 2, 3, 4, 5, 6, 7, 8, 9, 10],
            }),
            suggested_ast_repair_op: "replace_expression_with_".repeat(10),
        };
        let capped = d.to_json_capped();
        assert!(capped.len() <= 250, "len was {}", capped.len());
        let reparsed: serde_json::Value = serde_json::from_str(&capped).expect("valid JSON");
        assert!(reparsed.is_object());
    }

    #[test]
    fn alu_slice_if_and_array_round_trip() {
        let src = "\
@epoch(1)
@intent(\"Test ALU, if/else, and array literal round-trip\")
@provenance(human,1,aion.init)
@effects(pure)
@fp(strict)
fn test.mix(x:f32,gain:f32,bias:f32)->out:f32{
  let t:f32=alu::fma<f32>(x,gain,bias)[rounding=rn,overflow=trap];
  let arr:Array<u8,2>=Array<u8,2>[u8(1),u8(2)];
  let v:Slice<u8>=slice(arr,u32(0),u32(2),mut=false):u8;
  if(alu::flt<bool>(t,f32(0.0))){
    return f32(0.0);
  }else{
    return t;
  }
}
";
        let nodes = parse_aion_module(src).expect("complex fn parses");
        assert_eq!(format_aion_module(&nodes), src);
    }
}
