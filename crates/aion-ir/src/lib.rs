// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//! `aion-ir`: Canonical `C1t_cc` `.aion` AST, 4-way `BLAKE3-256` hashing, `B2-obj` codec & `.aib`.

pub mod cbor;
mod format;
mod hash;
mod mix;
mod parser;
pub mod upgrade;

use serde::{Deserialize, Serialize};

pub use format::{format_aion_module, format_aion_node};
pub use hash::{
    compute_node_hashes, decode_b2_obj, encode_b2_obj, verify_effect_lattice,
    verify_specialist_lock,
};
pub use mix::*;
pub use parser::parse_aion_module;

pub const LANG_EPOCH: u32 = 1;
pub const MAX_AST_DEPTH: usize = 64;
pub const MAX_BYTE_LIT_LEN: usize = 4096;
pub const MAX_ITERS_CAP: u32 = 65_536;
pub const MAX_UNROLL_CAP: u32 = 16;
pub const MAX_DEPTH_CAP: u32 = 32;
pub const WHILE_FUEL_CAP: u32 = 16_777_216;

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
    Vec { elem: Box<Type>, lanes: u32 },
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
pub enum Pattern {
    Wild,
    Bind(String),
    Lit(ScalarLit),
    Enum {
        enum_id: String,
        variant: String,
        payload: Option<Box<Pattern>>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatchArm {
    pub pat: Pattern,
    pub body: Expr,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructDecl {
    pub lang_epoch: u32,
    pub id: String,
    pub intent: String,
    pub provenance: Provenance,
    pub effects: Vec<String>,
    pub align: u32,
    pub fields: Vec<Param>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnumVariant {
    pub name: String,
    pub tag: i64,
    pub payload: Option<Type>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnumDecl {
    pub lang_epoch: u32,
    pub id: String,
    pub intent: String,
    pub provenance: Provenance,
    pub effects: Vec<String>,
    pub tag_type: Type,
    pub exhaustive: bool,
    pub variants: Vec<EnumVariant>,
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
    SimdLaneOp {
        op: String,
        elem_type: Type,
        lanes: u32,
        args: Vec<Expr>,
        rounding: Option<String>,
        overflow: Option<String>,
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
    StructLit {
        struct_id: String,
        fields: Vec<(String, Expr)>,
    },
    Field {
        base: Box<Expr>,
        name: String,
    },
    EnumLit {
        enum_id: String,
        variant: String,
        payload: Option<Box<Expr>>,
    },
    Match {
        scrutinee: Box<Expr>,
        arms: Vec<MatchArm>,
    },
    IndexGet {
        base: Box<Expr>,
        index: Box<Expr>,
        elem_type: Type,
    },
    SetMut {
        target: String,
        field: Option<String>,
        index: Option<Box<Expr>>,
        val: Box<Expr>,
        body: Box<Expr>,
    },
    ForRange {
        var: String,
        ty: Type,
        start: Box<Expr>,
        end: Box<Expr>,
        step: Option<Box<Expr>>,
        unroll: Option<u32>,
        invariant: Option<Box<Expr>>,
        decreases: Option<Box<Expr>>,
        body: Box<Expr>,
    },
    While {
        max_iters: u32,
        invariant: Option<Box<Expr>>,
        decreases: Box<Expr>,
        cond: Box<Expr>,
        body: Box<Expr>,
    },
    Break,
    Continue,
    Assert(Box<Expr>),
    Unreachable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FnNode {
    pub lang_epoch: u32,
    pub id: String,
    pub intent: String,
    pub provenance: Provenance,
    pub effects: Vec<String>,
    pub fp: String,
    pub max_depth: Option<u32>,
    pub inputs: Vec<Param>,
    pub output: Param,
    pub requires: Vec<Expr>,
    pub ensures: Vec<Expr>,
    pub scalar_oracle: Option<Expr>,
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
    Struct(StructDecl),
    Enum(EnumDecl),
}

impl TopNode {
    pub fn id(&self) -> &str {
        match self {
            TopNode::Fn(f) => &f.id,
            TopNode::ExternCpp(e) => &e.id,
            TopNode::Struct(s) => &s.id,
            TopNode::Enum(e) => &e.id,
        }
    }

    pub fn effects(&self) -> &[String] {
        match self {
            TopNode::Fn(f) => &f.effects,
            TopNode::ExternCpp(e) => &e.effects,
            TopNode::Struct(s) => &s.effects,
            TopNode::Enum(e) => &e.effects,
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

    #[test]
    fn wave1_policy_hash_preserved() {
        let nodes = parse_aion_module(HELLO_MODULE).expect("hello module parses");
        let h = compute_node_hashes(&nodes[0]);
        assert_eq!(
            h.policy_hash,
            "c253a8753412bf2db76d99a23fa45d39ca94d3d3f0432aadf7fd896c61ea8975"
        );
    }

    #[test]
    fn wave2_struct_enum_match_round_trip() {
        let src = "\
@epoch(1)
@intent(\"2D float vector\")
@provenance(human,1,aion.test)
@effects(pure)
struct pkg.Vec2 align(8){
  x:f32,
  y:f32,
}

@epoch(1)
@intent(\"State machine enum\")
@provenance(human,1,aion.test)
@effects(pure)
enum pkg.State:u8{
  Idle=0,
  Running(u32)=1,
}

@epoch(1)
@intent(\"Non-exhaustive enum\")
@provenance(human,1,aion.test)
@effects(pure)
@exhaustive(false)
enum pkg.ExtCode:i16{
  Ok=0,
  Err=-1,
}

@epoch(1)
@intent(\"Construct struct and match enum\")
@provenance(human,1,aion.test)
@effects(pure)
@fp(strict)
@max_depth(8)
@requires(alu::ge_s<bool>(x,i32(0)))
@ensures(alu::ge_s<bool>(out,i32(0)))
@oracle{alu::add<i32>(x,i32(1))[overflow=trap]}
fn pkg.step(x:i32,s:pkg.State)->out:i32{
  let p:pkg.Vec2=pkg.Vec2{x:f32(1.0),y:f32(2.0)};
  let px:f32=p.x;
  let idle:pkg.State=pkg.State::Idle;
  let run:pkg.State=pkg.State::Running(u32(7));
  match(s){
    pkg.State::Idle=>{
      return i32(0);
    },
    pkg.State::Running(v)=>alu::add<i32>(x,alu::cast<i32>(v))[overflow=trap],
  }
}
";
        let nodes = parse_aion_module(src).expect("wave2 struct/enum/match parses");
        assert_eq!(nodes.len(), 4);
        let formatted = format_aion_module(&nodes);
        assert_eq!(formatted, src);
        let reparsed = parse_aion_module(&formatted).expect("reparses");
        assert_eq!(reparsed, nodes);
        assert!(!formatted.contains('\t'));
        assert!(!formatted.contains('\r'));
    }

    #[test]
    fn wave2_loops_mut_index_assert_unreachable_round_trip() {
        let src = "\
@epoch(1)
@intent(\"Bounded loops, mutation, indexing, assert, unreachable\")
@provenance(human,1,aion.test)
@effects(mem.arg_mut)
@fp(strict)
fn pkg.loops(s:SliceMut<u32>,n:u32)->out:u32{
  let mut acc:u32=u32(0);
  let slen:u64=s.len;
  assert(alu::ge_u<bool>(slen,alu::cast<u64>(n)));
  for i:u32 in u32(0)..n step u32(1) @unroll(4) @invariant(alu::le_u<bool>(i,n)) @decreases(alu::sub<u32>(n,i)[overflow=trap]){
    let cur:u32=s[i]:u32;
    set acc=alu::add<u32>(acc,cur)[overflow=trap];
    set s[i]=acc;
    if(alu::eq<bool>(cur,u32(99))){
      break;
    }
    if(alu::eq<bool>(cur,u32(0))){
      continue;
    }
  }
  let mut k:u32=n;
  @max_iters(1024)
  @invariant(alu::le_u<bool>(k,n))
  @decreases(k)
  while(alu::gt_u<bool>(k,u32(0))){
    set k=alu::sub<u32>(k,u32(1))[overflow=trap];
  }
  if(alu::gt_u<bool>(acc,u32(1000000))){
    unreachable();
  }
  return acc;
}
";
        let nodes = parse_aion_module(src).expect("wave2 loops module parses");
        let formatted = format_aion_module(&nodes);
        assert_eq!(formatted, src);
        let reparsed = parse_aion_module(&formatted).expect("reparses");
        assert_eq!(reparsed, nodes);
    }

    #[test]
    fn wave2_validation_diagnostics() {
        let base_fn = |body: &str, attrs: &str, eff: &str| {
            format!(
                "@epoch(1)\n@intent(\"t\")\n@provenance(human,1,t)\n@effects({eff})\n@fp(strict)\n{attrs}fn t.f(x:i32)->out:i32{{\n{body}\n}}\n"
            )
        };

        // MAX_ITERS_CAP_EXCEEDED
        let too_many_iters = base_fn(
            "  @max_iters(65537)\n  @decreases(x)\n  while(alu::gt_s<bool>(x,i32(0))){\n    break;\n  }\n  return i32(0);",
            "",
            "pure",
        );
        assert_eq!(
            parse_aion_module(&too_many_iters).unwrap_err().error_code,
            "MAX_ITERS_CAP_EXCEEDED"
        );

        // MAX_DEPTH_EXCEEDED
        let too_deep = base_fn("  return x;", "@max_depth(33)\n", "pure");
        assert_eq!(
            parse_aion_module(&too_deep).unwrap_err().error_code,
            "MAX_DEPTH_EXCEEDED"
        );

        // BREAK_OUTSIDE_LOOP
        let bad_break = base_fn("  break;\n  return x;", "", "pure");
        assert_eq!(
            parse_aion_module(&bad_break).unwrap_err().error_code,
            "BREAK_OUTSIDE_LOOP"
        );

        // CONTINUE_OUTSIDE_LOOP
        let bad_cont = base_fn("  continue;\n  return x;", "", "pure");
        assert_eq!(
            parse_aion_module(&bad_cont).unwrap_err().error_code,
            "CONTINUE_OUTSIDE_LOOP"
        );

        // UNINITIALIZED_RETURN
        let no_ret = base_fn("  if(alu::gt_s<bool>(x,i32(0))){\n    return x;\n  }", "", "pure");
        assert_eq!(
            parse_aion_module(&no_ret).unwrap_err().error_code,
            "UNINITIALIZED_RETURN"
        );

        // SHADOWED_BINDING
        let shadowed = base_fn("  let x:i32=i32(1);\n  return x;", "", "pure");
        assert_eq!(
            parse_aion_module(&shadowed).unwrap_err().error_code,
            "SHADOWED_BINDING"
        );

        // RESERVED_KEYWORD_BINDING
        let reserved = base_fn("  let __tmp:i32=i32(1);\n  return __tmp;", "", "pure");
        assert_eq!(
            parse_aion_module(&reserved).unwrap_err().error_code,
            "RESERVED_KEYWORD_BINDING"
        );

        // MEM_ARG_MUT_MISSING
        let missing_mut_eff = base_fn("  set x=i32(1);\n  return x;", "", "pure");
        assert_eq!(
            parse_aion_module(&missing_mut_eff).unwrap_err().error_code,
            "MEM_ARG_MUT_MISSING"
        );

        // ForRange step overflow=wrap rejection
        let bad_step = base_fn(
            "  for i:u32 in u32(0)..u32(10) step alu::add<u32>(u32(1),u32(0))[overflow=wrap]{\n    break;\n  }\n  return x;",
            "",
            "pure",
        );
        assert_eq!(
            parse_aion_module(&bad_step).unwrap_err().error_code,
            "FOR_STEP_OVERFLOW_WRAP"
        );
    }

    #[test]
    fn wave2_hash_separation_contract_oracle_body() {
        let src = "\
@epoch(1)
@intent(\"Hash separation test\")
@provenance(human,1,t)
@effects(pure)
@fp(strict)
@requires(alu::ge_s<bool>(x,i32(0)))
@ensures(alu::gt_s<bool>(out,i32(0)))
@oracle{alu::add<i32>(x,i32(1))[overflow=trap]}
fn t.inc(x:i32)->out:i32{
  return alu::add<i32>(x,i32(1))[overflow=trap];
}
";
        let base_nodes = parse_aion_module(src).unwrap();
        let base_h = compute_node_hashes(&base_nodes[0]);

        // Changing requires changes contract_hash only.
        let mut req_mod = base_nodes[0].clone();
        if let TopNode::Fn(f) = &mut req_mod {
            f.requires.push(Expr::Lit(ScalarLit::Bool(true)));
        }
        let req_h = compute_node_hashes(&req_mod);
        assert_ne!(req_h.contract_hash, base_h.contract_hash);
        assert_eq!(req_h.oracle_hash, base_h.oracle_hash);
        assert_eq!(req_h.body_hash, base_h.body_hash);

        // Changing scalar_oracle changes oracle_hash only.
        let mut or_mod = base_nodes[0].clone();
        if let TopNode::Fn(f) = &mut or_mod {
            f.scalar_oracle = Some(Expr::Ref("x".to_string()));
        }
        let or_h = compute_node_hashes(&or_mod);
        assert_eq!(or_h.contract_hash, base_h.contract_hash);
        assert_ne!(or_h.oracle_hash, base_h.oracle_hash);
        assert_eq!(or_h.body_hash, base_h.body_hash);

        // Changing body changes body_hash only.
        let mut body_mod = base_nodes[0].clone();
        if let TopNode::Fn(f) = &mut body_mod {
            f.body = Expr::Return(Box::new(Expr::Ref("x".to_string())));
        }
        let body_h = compute_node_hashes(&body_mod);
        assert_eq!(body_h.contract_hash, base_h.contract_hash);
        assert_eq!(body_h.oracle_hash, base_h.oracle_hash);
        assert_ne!(body_h.body_hash, base_h.body_hash);
    }

    #[test]
    fn wave2_effect_lattice_walks_new_exprs() {
        let src = "\
@epoch(1)
@intent(\"FFI helper\")
@provenance(architect,1,t)
@effects(ffi.external)
extern \"AionAbiV1\" lib(aion_std_io,\"^1.0.0\") sym(\"aion_ping\") trampoline(noexcept_catch_status) fn io.ping(x:i32)->rc:i32;

@epoch(1)
@intent(\"Pure caller hiding ffi call inside while loop\")
@provenance(human,1,t)
@effects(pure)
@fp(strict)
fn t.bad(n:u32)->rc:i32{
  let mut k:u32=n;
  @max_iters(16)
  @decreases(k)
  while(alu::gt_u<bool>(k,u32(0))){
    assert(alu::eq<bool>(io.ping(i32(0)),i32(0)));
    set k=alu::sub<u32>(k,u32(1))[overflow=trap];
  }
  return i32(0);
}
";
        let nodes = parse_aion_module(src).expect("parses");
        assert_eq!(
            verify_effect_lattice(&nodes).unwrap_err().error_code,
            "EFFECT_VIOLATION"
        );
    }

    #[test]
    fn wave3_vec_and_simd_round_trip() {
        let src = "\
@epoch(1)
@intent(\"SIMD dot and store kernel\")
@provenance(human,1,aion.test)
@effects(mem.arg_mut)
@fp(strict)
fn simd.demo(a:Slice<f32>,b:Slice<f32>,dst:SliceMut<f32>,idx:u32)->out:f32{
  let va:Vec<f32,16>=simd::vload<f32,16>(a,idx);
  let vb:Vec<f32,16>=simd::vload<f32,16>(b,idx);
  let zero:Vec<f32,16>=simd::vsplat<f32,16>(f32(0.0));
  let acc:Vec<f32,16>=simd::vfma<f32,16>(va,vb,zero)[rounding=rn];
  let sum:Vec<f32,16>=simd::vadd<f32,16>(acc,va)[rounding=rn,overflow=trap];
  simd::vstore<f32,16>(dst,idx,sum);
  return simd::vreduce_add<f32,16>(acc);
}
";
        let nodes = parse_aion_module(src).expect("wave3 simd module parses");
        assert_eq!(nodes.len(), 1);
        let formatted = format_aion_module(&nodes);
        assert_eq!(formatted, src);
        let reparsed = parse_aion_module(&formatted).expect("reparses");
        assert_eq!(reparsed, nodes);
        assert!(!formatted.contains('\t'));
        assert!(!formatted.contains('\r'));
    }

    #[test]
    fn wave3_vec_rejects_invalid_lanes_ops_and_vstore_mut() {
        let make = |sig_and_body: &str, eff: &str| {
            format!(
                "@epoch(1)\n@intent(\"t\")\n@provenance(human,1,t)\n@effects({eff})\n@fp(strict)\nfn t.f{sig_and_body}\n"
            )
        };

        // Invalid lane counts.
        for bad_lane in [0, 3, 5, 12, 128] {
            let src = make(
                &format!("(v:Vec<f32,{bad_lane}>)->o:Vec<f32,{bad_lane}>{{\n  return v;\n}}"),
                "pure",
            );
            assert_eq!(
                parse_aion_module(&src).unwrap_err().error_code,
                "INVALID_VEC_LANES",
                "expected rejection for lanes={bad_lane}"
            );
        }

        // Non-scalar Vec element type.
        let non_scalar = make("(v:Vec<Array<f32,4>,4>)->o:u32{\n  return u32(0);\n}", "pure");
        assert_eq!(
            parse_aion_module(&non_scalar).unwrap_err().error_code,
            "INVALID_VEC_ELEM"
        );

        // Invalid simd op lane count.
        let bad_simd_lanes = make(
            "(x:f32)->o:Vec<f32,3>{\n  return simd::vsplat<f32,3>(x);\n}",
            "pure",
        );
        assert_eq!(
            parse_aion_module(&bad_simd_lanes).unwrap_err().error_code,
            "INVALID_VEC_LANES"
        );

        // Unknown op name.
        let unknown_op = make(
            "(x:f32)->o:Vec<f32,4>{\n  return simd::vfoo<f32,4>(x);\n}",
            "pure",
        );
        assert_eq!(
            parse_aion_module(&unknown_op).unwrap_err().error_code,
            "UNKNOWN_SIMD_OP"
        );

        // Wrong arity.
        let bad_arity = make(
            "(a:Vec<f32,4>,b:Vec<f32,4>)->o:Vec<f32,4>{\n  return simd::vfma<f32,4>(a,b);\n}",
            "pure",
        );
        assert_eq!(
            parse_aion_module(&bad_arity).unwrap_err().error_code,
            "SIMD_ARITY_MISMATCH"
        );

        // vstore into param without mem.arg_mut.
        let bad_vstore = make(
            "(dst:SliceMut<f32>,v:Vec<f32,16>)->o:unit{\n  simd::vstore<f32,16>(dst,u32(0),v);\n}",
            "pure",
        );
        assert_eq!(
            parse_aion_module(&bad_vstore).unwrap_err().error_code,
            "MEM_ARG_MUT_MISSING"
        );

        // vstore into param-derived slice without mem.arg_mut.
        let bad_vstore_derived = make(
            "(dst:SliceMut<f32>,v:Vec<f32,16>)->o:unit{\n  let sub:SliceMut<f32>=slice(dst,u32(0),u32(16),mut=true):f32;\n  simd::vstore<f32,16>(sub,u32(0),v);\n}",
            "pure",
        );
        assert_eq!(
            parse_aion_module(&bad_vstore_derived).unwrap_err().error_code,
            "MEM_ARG_MUT_MISSING"
        );
    }

    #[test]
    fn wave3_simd_b2_obj_tag_and_body_hash() {
        let src_rn = "\
@epoch(1)
@intent(\"SIMD B2-obj and hash test\")
@provenance(human,1,t)
@effects(pure)
@fp(strict)
fn t.vfma(a:Vec<f32,16>,b:Vec<f32,16>,c:Vec<f32,16>)->out:Vec<f32,16>{
  return simd::vfma<f32,16>(a,b,c)[rounding=rn];
}
";
        let src_rz = src_rn.replace("[rounding=rn]", "[rounding=rz]");
        let nodes_rn = parse_aion_module(src_rn).expect("rn parses");
        let nodes_rz = parse_aion_module(&src_rz).expect("rz parses");

        let b2 = encode_b2_obj(&nodes_rn[0]);
        let ret_val = &b2["b"]["v"];
        assert_eq!(ret_val["k"], "Sv");
        assert_eq!(ret_val["op"], "vfma");
        assert_eq!(ret_val["t"], "f32");
        assert_eq!(ret_val["l"], 16);
        assert_eq!(ret_val["rn"], "rn");

        let h_rn = compute_node_hashes(&nodes_rn[0]);
        let h_rz = compute_node_hashes(&nodes_rz[0]);
        assert_eq!(h_rn.contract_hash, h_rz.contract_hash);
        assert_eq!(h_rn.oracle_hash, h_rz.oracle_hash);
        assert_ne!(h_rn.body_hash, h_rz.body_hash);
        assert_eq!(h_rn.policy_hash, h_rz.policy_hash);
    }

    #[test]
    fn wave3_simd_effect_lattice_walks_args() {
        let src = "\
@epoch(1)
@intent(\"FFI helper\")
@provenance(architect,1,t)
@effects(ffi.external)
extern \"AionAbiV1\" lib(aion_std_io,\"^1.0.0\") sym(\"aion_ping\") trampoline(noexcept_catch_status) fn io.ping(x:i32)->rc:i32;

@epoch(1)
@intent(\"Pure caller hiding ffi call inside simd::vsplat\")
@provenance(human,1,t)
@effects(pure)
@fp(strict)
fn t.bad()->out:Vec<i32,4>{
  return simd::vsplat<i32,4>(io.ping(i32(0)));
}
";
        let nodes = parse_aion_module(src).expect("parses");
        assert_eq!(
            verify_effect_lattice(&nodes).unwrap_err().error_code,
            "EFFECT_VIOLATION"
        );
    }

    #[test]
    fn type_decls_default_to_pure_effects() {
        let src = "\
@epoch(1)
@intent(\"Point without explicit @effects\")
@provenance(human,1,t)
struct geo.Pt align(8){
  x:f32,
  y:f32,
}

@epoch(1)
@intent(\"State without explicit @effects\")
@provenance(human,1,t)
enum ab.State:u8{
  Idle=0,
  Running(u32)=1,
  Fault(i32)=2,
}
";
        let nodes = parse_aion_module(src).expect("type decls default to pure");
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].effects(), &["pure"]);
        assert_eq!(nodes[1].effects(), &["pure"]);
        let formatted = format_aion_module(&nodes);
        assert!(formatted.contains("@effects(pure)"));
        assert_eq!(parse_aion_module(&formatted).unwrap(), nodes);

        let bad = "\
@epoch(1)
@intent(\"Invalid impure enum\")
@provenance(human,1,t)
@effects(io.fs)
enum ab.Bad:u8{
  A=0,
}
";
        assert_eq!(
            parse_aion_module(bad).unwrap_err().error_code,
            "INVALID_EFFECTS"
        );
    }

    #[test]
    fn wave5_b2_obj_round_trip_all_variants() {
        // 1. Hello world module (Fn + ExternCpp + ByteLit + SliceView + Call + Let + Return).
        let hello = parse_aion_module(HELLO_MODULE).expect("hello parses");
        for node in &hello {
            let enc = encode_b2_obj(node);
            let dec = decode_b2_obj(&enc).expect("hello b2 decodes");
            assert_eq!(&dec, node);
        }

        // 2. Struct / Enum / Match / StructLit / Field / EnumLit / requires / ensures / oracle.
        let struct_enum_src = "\
@epoch(1)
@intent(\"2D point\")
@provenance(human,1,aion.test)
@effects(pure)
struct ab.Pt align(8){
  x:f32,
  y:f32,
}

@epoch(1)
@intent(\"State machine\")
@provenance(human,1,aion.test)
@effects(pure)
enum ab.State:u8{
  Idle=0,
  Running(u32)=1,
  Fault(i32)=2,
}

@epoch(1)
@intent(\"Match and construct\")
@provenance(human,1,aion.test)
@effects(pure)
@fp(strict)
@max_depth(8)
@requires(alu::ge_s<bool>(x,i32(0)))
@ensures(alu::ge_s<bool>(out,i32(0)))
@oracle{alu::add<i32>(x,i32(1))[overflow=trap]}
fn ab.step(x:i32,s:ab.State)->out:i32{
  let p:ab.Pt=ab.Pt{x:f32(1.0),y:f32(2.0)};
  let _px:f32=p.x;
  let _idle:ab.State=ab.State::Idle;
  let _run:ab.State=ab.State::Running(u32(7));
  match(s){
    ab.State::Idle=>i32(0),
    ab.State::Running(v)=>alu::add<i32>(x,alu::cast<i32>(v))[overflow=trap],
    ab.State::Fault(_)=>i32(1),
  }
}
";
        let se_nodes = parse_aion_module(struct_enum_src).expect("struct/enum parses");
        for node in &se_nodes {
            let enc = encode_b2_obj(node);
            let dec = decode_b2_obj(&enc).expect("struct/enum b2 decodes");
            assert_eq!(&dec, node);
        }

        // 3. ForRange / While / Assert / Unreachable / SetMut / IndexGet / Break / Continue / If / ArrayLit.
        let loop_src = "\
@epoch(1)
@intent(\"Loops and mutation\")
@provenance(human,1,aion.test)
@effects(mem.arg_mut)
@fp(strict)
fn ab.loops(s:SliceMut<u32>,n:u32)->out:u32{
  let mut acc:u32=u32(0);
  let _arr:Array<u32,2>=Array<u32,2>[u32(1),u32(2)];
  assert(alu::ge_u<bool>(s.len,alu::cast<u64>(n)));
  for i:u32 in u32(0)..n step u32(1) @unroll(4) @invariant(alu::le_u<bool>(i,n)) @decreases(alu::sub<u32>(n,i)[overflow=trap]){
    let cur:u32=s[i]:u32;
    set acc=alu::add<u32>(acc,cur)[overflow=trap];
    set s[i]=acc;
    if(alu::eq<bool>(cur,u32(9))){
      break;
    }
    if(alu::eq<bool>(cur,u32(0))){
      continue;
    }
  }
  let mut k:u32=n;
  @max_iters(1024)
  @invariant(alu::le_u<bool>(k,n))
  @decreases(k)
  while(alu::gt_u<bool>(k,u32(0))){
    set k=alu::sub<u32>(k,u32(1))[overflow=trap];
  }
  if(alu::gt_u<bool>(acc,u32(100))){
    unreachable();
  }
  return acc;
}
";
        let loop_nodes = parse_aion_module(loop_src).expect("loop parses");
        for node in &loop_nodes {
            let enc = encode_b2_obj(node);
            let dec = decode_b2_obj(&enc).expect("loop b2 decodes");
            assert_eq!(&dec, node);
        }

        // 4. u64::MAX and F64Bits(u64::MAX) plus Vec<f32,16> / SimdLaneOp.
        let extreme_node = TopNode::Fn(FnNode {
            lang_epoch: LANG_EPOCH,
            id: "ab.extreme_simd".to_string(),
            intent: "Round-trip u64::MAX and SIMD".to_string(),
            provenance: Provenance {
                author: "human".to_string(),
                epoch: LANG_EPOCH,
                tool: "test".to_string(),
            },
            effects: vec!["pure".to_string()],
            fp: "strict".to_string(),
            max_depth: None,
            inputs: vec![
                Param {
                    name: "a".to_string(),
                    ty: Type::Vec {
                        elem: Box::new(Type::F32),
                        lanes: 16,
                    },
                },
                Param {
                    name: "mask".to_string(),
                    ty: Type::U64,
                },
            ],
            output: Param {
                name: "out".to_string(),
                ty: Type::Vec {
                    elem: Box::new(Type::F32),
                    lanes: 16,
                },
            },
            requires: vec![Expr::ScalarAlu {
                op: "eq".to_string(),
                ty: Type::Bool,
                args: vec![Expr::Ref("mask".to_string()), Expr::Lit(ScalarLit::U64(u64::MAX))],
                overflow: None,
                rounding: None,
            }],
            ensures: vec![],
            scalar_oracle: Some(Expr::Lit(ScalarLit::F64Bits(u64::MAX))),
            body: Expr::SimdLaneOp {
                op: "vadd".to_string(),
                elem_type: Type::F32,
                lanes: 16,
                args: vec![
                    Expr::Ref("a".to_string()),
                    Expr::SimdLaneOp {
                        op: "vsplat".to_string(),
                        elem_type: Type::F32,
                        lanes: 16,
                        args: vec![Expr::Lit(ScalarLit::F32Bits(1.0f32.to_bits()))],
                        rounding: None,
                        overflow: None,
                    },
                ],
                rounding: Some("rn".to_string()),
                overflow: Some("trap".to_string()),
            },
        });
        let ext_enc = encode_b2_obj(&extreme_node);
        let ext_dec = decode_b2_obj(&ext_enc).expect("extreme simd decodes");
        assert_eq!(ext_dec, extreme_node);

        // 5. Rejections: unknown tag, malformed type, missing field.
        assert!(decode_b2_obj(&serde_json::json!({"k":"Nope","i":"x","e":1,"in":"","pr":{"a":"h","e":1,"t":"t"},"ef":[]})).is_err());
        assert!(decode_b2_obj(&serde_json::json!({"k":"St","i":"x","e":1,"in":"","pr":{"a":"h","e":1,"t":"t"},"ef":[],"al":8,"fs":[{"n":"a","t":"Bad<1,2>"}]})).is_err());
        assert!(decode_b2_obj(&serde_json::json!({"k":"Fn","i":"x","e":1})).is_err());
    }
}
