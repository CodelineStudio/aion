// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//! `B2-obj` Draft 2020-12 JSON Schema, strict runtime validator, and stdio MCP JSON-RPC 2.0 server.

use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;

use aion_codegen_cpu::{CodegenOptions, CodegenTier};
use aion_ir::{
    AionDiagnostic, TopNode, compute_node_hashes, decode_b2_obj, format_aion_module,
    format_aion_node, parse_aion_module, verify_effect_lattice, verify_specialist_lock,
};
use aion_verify::{VerifyConfig, verify_module};
use serde_json::{Map, Value, json};

const DEFAULT_VERIFY_WORKDIR: &str = "/opt/aion-build/verify";
const MAX_VALIDATE_DEPTH: usize = 128;

const SIMD_OPS: &[&str] = &[
    "vsplat",
    "vload",
    "vstore",
    "vadd",
    "vsub",
    "vmul",
    "vfma",
    "vmin",
    "vmax",
    "vabs",
    "vsqrt",
    "vreduce_add",
    "vreduce_max",
    "vreduce_min",
];

const SIMD_LANES: &[u64] = &[1, 2, 4, 8, 16, 32, 64];

const INT_SCALAR_TAGS: &[&str] = &["u8", "u16", "u32", "u64", "i8", "i16", "i32", "i64"];
const FLOAT_SCALAR_TAGS: &[&str] = &["f32", "f64"];

/// Return the strict `llguidance`-compatible Draft 2020-12 JSON Schema for canonical `B2-obj` nodes.
pub fn b2_obj_json_schema() -> Value {
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://aion.dev/schemas/b2-obj-v1.json",
        "title": "Aion B2-obj Canonical AST Node",
        "$ref": "#/$defs/TopNode",
        "$defs": {
            "TopNode": {
                "oneOf": [
                    { "$ref": "#/$defs/TopFn" },
                    { "$ref": "#/$defs/TopExt" },
                    { "$ref": "#/$defs/TopSt" },
                    { "$ref": "#/$defs/TopEn" }
                ]
            },
            "Provenance": {
                "type": "object",
                "required": ["a", "e", "t"],
                "properties": {
                    "a": { "type": "string" },
                    "e": { "type": "integer", "minimum": 0 },
                    "t": { "type": "string" }
                },
                "additionalProperties": false
            },
            "Param": {
                "type": "object",
                "required": ["n", "t"],
                "properties": {
                    "n": { "type": "string" },
                    "t": { "type": "string" }
                },
                "additionalProperties": false
            },
            "EnumVariant": {
                "type": "object",
                "required": ["n", "tg"],
                "properties": {
                    "n": { "type": "string" },
                    "tg": { "type": "integer" },
                    "pl": { "type": "string" }
                },
                "additionalProperties": false
            },
            "TopFn": {
                "type": "object",
                "required": ["k", "e", "i", "in", "pr", "ef", "fp", "ps", "o", "b"],
                "properties": {
                    "k": { "const": "Fn" },
                    "e": { "type": "integer", "minimum": 0 },
                    "i": { "type": "string" },
                    "in": { "type": "string" },
                    "pr": { "$ref": "#/$defs/Provenance" },
                    "ef": { "type": "array", "items": { "type": "string" } },
                    "fp": { "type": "string" },
                    "md": { "type": "integer", "minimum": 0 },
                    "ps": { "type": "array", "items": { "$ref": "#/$defs/Param" } },
                    "o": { "$ref": "#/$defs/Param" },
                    "req": { "type": "array", "items": { "$ref": "#/$defs/Expr" } },
                    "ens": { "type": "array", "items": { "$ref": "#/$defs/Expr" } },
                    "or": { "$ref": "#/$defs/Expr" },
                    "b": { "$ref": "#/$defs/Expr" }
                },
                "additionalProperties": false
            },
            "TopExt": {
                "type": "object",
                "required": ["k", "e", "i", "in", "pr", "ef", "ab", "li", "sv", "sy", "tr", "df", "mx", "vz", "ps", "o"],
                "properties": {
                    "k": { "const": "Ext" },
                    "e": { "type": "integer", "minimum": 0 },
                    "i": { "type": "string" },
                    "in": { "type": "string" },
                    "pr": { "$ref": "#/$defs/Provenance" },
                    "ef": { "type": "array", "items": { "type": "string" } },
                    "ab": { "type": "string" },
                    "li": { "type": "string" },
                    "sv": { "type": "string" },
                    "sy": { "type": "string" },
                    "tr": { "type": "string" },
                    "df": { "type": "null" },
                    "mx": { "type": "boolean" },
                    "vz": { "type": "boolean" },
                    "ps": { "type": "array", "items": { "$ref": "#/$defs/Param" } },
                    "o": { "$ref": "#/$defs/Param" }
                },
                "additionalProperties": false
            },
            "TopSt": {
                "type": "object",
                "required": ["k", "e", "i", "in", "pr", "ef", "al", "fs"],
                "properties": {
                    "k": { "const": "St" },
                    "e": { "type": "integer", "minimum": 0 },
                    "i": { "type": "string" },
                    "in": { "type": "string" },
                    "pr": { "$ref": "#/$defs/Provenance" },
                    "ef": { "type": "array", "items": { "type": "string" } },
                    "al": { "type": "integer", "minimum": 0 },
                    "fs": { "type": "array", "items": { "$ref": "#/$defs/Param" } }
                },
                "additionalProperties": false
            },
            "TopEn": {
                "type": "object",
                "required": ["k", "e", "i", "in", "pr", "ef", "tt", "ex", "vs"],
                "properties": {
                    "k": { "const": "En" },
                    "e": { "type": "integer", "minimum": 0 },
                    "i": { "type": "string" },
                    "in": { "type": "string" },
                    "pr": { "$ref": "#/$defs/Provenance" },
                    "ef": { "type": "array", "items": { "type": "string" } },
                    "tt": { "type": "string" },
                    "ex": { "type": "boolean" },
                    "vs": { "type": "array", "items": { "$ref": "#/$defs/EnumVariant" } }
                },
                "additionalProperties": false
            },
            "ScalarLit": {
                "oneOf": [
                    {
                        "type": "object",
                        "required": ["t", "v"],
                        "properties": {
                            "t": { "enum": ["u8", "u16", "u32", "u64", "i8", "i16", "i32", "i64"] },
                            "v": { "type": "integer" }
                        },
                        "additionalProperties": false
                    },
                    {
                        "type": "object",
                        "required": ["t", "b"],
                        "properties": {
                            "t": { "enum": ["f32", "f64"] },
                            "b": { "type": "integer", "minimum": 0 }
                        },
                        "additionalProperties": false
                    },
                    {
                        "type": "object",
                        "required": ["t", "v"],
                        "properties": {
                            "t": { "const": "bool" },
                            "v": { "type": "boolean" }
                        },
                        "additionalProperties": false
                    }
                ]
            },
            "Pattern": {
                "oneOf": [
                    {
                        "type": "object",
                        "required": ["k"],
                        "properties": { "k": { "const": "W" } },
                        "additionalProperties": false
                    },
                    {
                        "type": "object",
                        "required": ["k", "n"],
                        "properties": {
                            "k": { "const": "B" },
                            "n": { "type": "string" }
                        },
                        "additionalProperties": false
                    },
                    {
                        "type": "object",
                        "required": ["k", "l"],
                        "properties": {
                            "k": { "const": "Lt" },
                            "l": { "$ref": "#/$defs/ScalarLit" }
                        },
                        "additionalProperties": false
                    },
                    {
                        "type": "object",
                        "required": ["k", "id", "v"],
                        "properties": {
                            "k": { "const": "En" },
                            "id": { "type": "string" },
                            "v": { "type": "string" },
                            "p": { "$ref": "#/$defs/Pattern" }
                        },
                        "additionalProperties": false
                    }
                ]
            },
            "MatchArm": {
                "type": "object",
                "required": ["p", "b"],
                "properties": {
                    "p": { "$ref": "#/$defs/Pattern" },
                    "b": { "$ref": "#/$defs/Expr" }
                },
                "additionalProperties": false
            },
            "StructFieldInit": {
                "type": "array",
                "prefixItems": [
                    { "type": "string" },
                    { "$ref": "#/$defs/Expr" }
                ],
                "minItems": 2,
                "maxItems": 2,
                "items": false
            },
            "Expr": {
                "oneOf": [
                    { "$ref": "#/$defs/ExprUnit" },
                    { "$ref": "#/$defs/ExprRef" },
                    { "$ref": "#/$defs/ExprLit" },
                    { "$ref": "#/$defs/ExprByteLit" },
                    { "$ref": "#/$defs/ExprArrayLit" },
                    { "$ref": "#/$defs/ExprCall" },
                    { "$ref": "#/$defs/ExprSliceView" },
                    { "$ref": "#/$defs/ExprSimdLaneOp" },
                    { "$ref": "#/$defs/ExprScalarAlu" },
                    { "$ref": "#/$defs/ExprIf" },
                    { "$ref": "#/$defs/ExprLet" },
                    { "$ref": "#/$defs/ExprReturn" },
                    { "$ref": "#/$defs/ExprSeq" },
                    { "$ref": "#/$defs/ExprStructLit" },
                    { "$ref": "#/$defs/ExprField" },
                    { "$ref": "#/$defs/ExprEnumLit" },
                    { "$ref": "#/$defs/ExprMatch" },
                    { "$ref": "#/$defs/ExprIndexGet" },
                    { "$ref": "#/$defs/ExprSetMut" },
                    { "$ref": "#/$defs/ExprForRange" },
                    { "$ref": "#/$defs/ExprWhile" },
                    { "$ref": "#/$defs/ExprBreak" },
                    { "$ref": "#/$defs/ExprContinue" },
                    { "$ref": "#/$defs/ExprAssert" },
                    { "$ref": "#/$defs/ExprUnreachable" }
                ]
            },
            "ExprUnit": {
                "type": "object",
                "required": ["k"],
                "properties": { "k": { "const": "U" } },
                "additionalProperties": false
            },
            "ExprRef": {
                "type": "object",
                "required": ["k", "n"],
                "properties": {
                    "k": { "const": "R" },
                    "n": { "type": "string" }
                },
                "additionalProperties": false
            },
            "ExprLit": {
                "type": "object",
                "required": ["k", "l"],
                "properties": {
                    "k": { "const": "Lt" },
                    "l": { "$ref": "#/$defs/ScalarLit" }
                },
                "additionalProperties": false
            },
            "ExprByteLit": {
                "type": "object",
                "required": ["k", "v"],
                "properties": {
                    "k": { "const": "Bl" },
                    "v": {
                        "type": "array",
                        "items": { "type": "integer", "minimum": 0, "maximum": 255 }
                    }
                },
                "additionalProperties": false
            },
            "ExprArrayLit": {
                "type": "object",
                "required": ["k", "t", "n", "es"],
                "properties": {
                    "k": { "const": "Ar" },
                    "t": { "type": "string" },
                    "n": { "type": "integer", "minimum": 0 },
                    "es": { "type": "array", "items": { "$ref": "#/$defs/Expr" } }
                },
                "additionalProperties": false
            },
            "ExprCall": {
                "type": "object",
                "required": ["k", "f", "as"],
                "properties": {
                    "k": { "const": "C" },
                    "f": { "type": "string" },
                    "as": { "type": "array", "items": { "$ref": "#/$defs/Expr" } },
                    "rt": { "type": "string" }
                },
                "additionalProperties": false
            },
            "ExprSliceView": {
                "type": "object",
                "required": ["k", "b", "o", "n", "m"],
                "properties": {
                    "k": { "const": "Sv" },
                    "b": { "$ref": "#/$defs/Expr" },
                    "o": { "$ref": "#/$defs/Expr" },
                    "n": { "$ref": "#/$defs/Expr" },
                    "m": { "type": "boolean" },
                    "t": { "type": "string" }
                },
                "additionalProperties": false
            },
            "ExprSimdLaneOp": {
                "type": "object",
                "required": ["k", "op", "t", "l", "as"],
                "properties": {
                    "k": { "const": "Sv" },
                    "op": {
                        "enum": [
                            "vsplat",
                            "vload",
                            "vstore",
                            "vadd",
                            "vsub",
                            "vmul",
                            "vfma",
                            "vmin",
                            "vmax",
                            "vabs",
                            "vsqrt",
                            "vreduce_add",
                            "vreduce_max",
                            "vreduce_min"
                        ]
                    },
                    "t": { "type": "string" },
                    "l": { "enum": [1, 2, 4, 8, 16, 32, 64] },
                    "as": { "type": "array", "items": { "$ref": "#/$defs/Expr" } },
                    "rn": { "type": "string" },
                    "ov": { "type": "string" }
                },
                "additionalProperties": false
            },
            "ExprScalarAlu": {
                "type": "object",
                "required": ["k", "op", "t", "as"],
                "properties": {
                    "k": { "const": "Al" },
                    "op": { "type": "string" },
                    "t": { "type": "string" },
                    "as": { "type": "array", "items": { "$ref": "#/$defs/Expr" } },
                    "ov": { "type": "string" },
                    "rn": { "type": "string" }
                },
                "additionalProperties": false
            },
            "ExprIf": {
                "type": "object",
                "required": ["k", "c", "th"],
                "properties": {
                    "k": { "const": "If" },
                    "c": { "$ref": "#/$defs/Expr" },
                    "th": { "$ref": "#/$defs/Expr" },
                    "el": { "$ref": "#/$defs/Expr" }
                },
                "additionalProperties": false
            },
            "ExprLet": {
                "type": "object",
                "required": ["k", "n", "m", "t", "v", "b"],
                "properties": {
                    "k": { "const": "L" },
                    "n": { "type": "string" },
                    "m": { "type": "boolean" },
                    "t": { "type": "string" },
                    "v": { "$ref": "#/$defs/Expr" },
                    "b": { "$ref": "#/$defs/Expr" }
                },
                "additionalProperties": false
            },
            "ExprReturn": {
                "type": "object",
                "required": ["k", "v"],
                "properties": {
                    "k": { "const": "Rt" },
                    "v": { "$ref": "#/$defs/Expr" }
                },
                "additionalProperties": false
            },
            "ExprSeq": {
                "type": "object",
                "required": ["k", "ss"],
                "properties": {
                    "k": { "const": "Sq" },
                    "ss": { "type": "array", "items": { "$ref": "#/$defs/Expr" } },
                    "tl": { "$ref": "#/$defs/Expr" }
                },
                "additionalProperties": false
            },
            "ExprStructLit": {
                "type": "object",
                "required": ["k", "id", "fs"],
                "properties": {
                    "k": { "const": "Sl" },
                    "id": { "type": "string" },
                    "fs": { "type": "array", "items": { "$ref": "#/$defs/StructFieldInit" } }
                },
                "additionalProperties": false
            },
            "ExprField": {
                "type": "object",
                "required": ["k", "b", "n"],
                "properties": {
                    "k": { "const": "Fd" },
                    "b": { "$ref": "#/$defs/Expr" },
                    "n": { "type": "string" }
                },
                "additionalProperties": false
            },
            "ExprEnumLit": {
                "type": "object",
                "required": ["k", "id", "v"],
                "properties": {
                    "k": { "const": "El" },
                    "id": { "type": "string" },
                    "v": { "type": "string" },
                    "p": { "$ref": "#/$defs/Expr" }
                },
                "additionalProperties": false
            },
            "ExprMatch": {
                "type": "object",
                "required": ["k", "s", "as"],
                "properties": {
                    "k": { "const": "X" },
                    "s": { "$ref": "#/$defs/Expr" },
                    "as": { "type": "array", "items": { "$ref": "#/$defs/MatchArm" } }
                },
                "additionalProperties": false
            },
            "ExprIndexGet": {
                "type": "object",
                "required": ["k", "b", "i", "t"],
                "properties": {
                    "k": { "const": "Ig" },
                    "b": { "$ref": "#/$defs/Expr" },
                    "i": { "$ref": "#/$defs/Expr" },
                    "t": { "type": "string" }
                },
                "additionalProperties": false
            },
            "ExprSetMut": {
                "type": "object",
                "required": ["k", "tg", "v", "b"],
                "properties": {
                    "k": { "const": "Sm" },
                    "tg": { "type": "string" },
                    "f": { "type": "string" },
                    "i": { "$ref": "#/$defs/Expr" },
                    "v": { "$ref": "#/$defs/Expr" },
                    "b": { "$ref": "#/$defs/Expr" }
                },
                "additionalProperties": false
            },
            "ExprForRange": {
                "type": "object",
                "required": ["k", "vr", "t", "st", "en", "b"],
                "properties": {
                    "k": { "const": "Fr" },
                    "vr": { "type": "string" },
                    "t": { "type": "string" },
                    "st": { "$ref": "#/$defs/Expr" },
                    "en": { "$ref": "#/$defs/Expr" },
                    "sp": { "$ref": "#/$defs/Expr" },
                    "un": { "type": "integer", "minimum": 1 },
                    "iv": { "$ref": "#/$defs/Expr" },
                    "dc": { "$ref": "#/$defs/Expr" },
                    "b": { "$ref": "#/$defs/Expr" }
                },
                "additionalProperties": false
            },
            "ExprWhile": {
                "type": "object",
                "required": ["k", "mi", "dc", "c", "b"],
                "properties": {
                    "k": { "const": "Wh" },
                    "mi": { "type": "integer", "minimum": 1 },
                    "iv": { "$ref": "#/$defs/Expr" },
                    "dc": { "$ref": "#/$defs/Expr" },
                    "c": { "$ref": "#/$defs/Expr" },
                    "b": { "$ref": "#/$defs/Expr" }
                },
                "additionalProperties": false
            },
            "ExprBreak": {
                "type": "object",
                "required": ["k"],
                "properties": { "k": { "const": "Br" } },
                "additionalProperties": false
            },
            "ExprContinue": {
                "type": "object",
                "required": ["k"],
                "properties": { "k": { "const": "Co" } },
                "additionalProperties": false
            },
            "ExprAssert": {
                "type": "object",
                "required": ["k", "e"],
                "properties": {
                    "k": { "const": "As" },
                    "e": { "$ref": "#/$defs/Expr" }
                },
                "additionalProperties": false
            },
            "ExprUnreachable": {
                "type": "object",
                "required": ["k"],
                "properties": { "k": { "const": "Ur" } },
                "additionalProperties": false
            }
        }
    })
}

/// Return the `llguidance`-native `B2-obj` JSON Schema with every `"oneOf"` rewritten to `"anyOf"`
/// so `llguidance 1.11.0` compiles strictly without `coerce_one_of=True`.
pub fn b2_obj_llg_schema() -> Value {
    let mut schema = b2_obj_json_schema();
    replace_one_of_with_any_of(&mut schema);
    schema
}

fn replace_one_of_with_any_of(val: &mut Value) {
    match val {
        Value::Object(map) => {
            if let Some(one_of) = map.remove("oneOf") {
                map.insert("anyOf".to_owned(), one_of);
            }
            for v in map.values_mut() {
                replace_one_of_with_any_of(v);
            }
        }
        Value::Array(arr) => {
            for v in arr.iter_mut() {
                replace_one_of_with_any_of(v);
            }
        }
        _ => {}
    }
}

/// Strictly validate a `B2-obj` JSON value: rejects missing `"k"`, unknown tags,
/// unknown properties, and `null` on optional fields (allowing only `Ext.df: null`).
pub fn validate_b2_obj(val: &Value) -> Result<(), String> {
    let obj = val
        .as_object()
        .ok_or_else(|| "B2-obj root must be a JSON object".to_owned())?;
    let tag = req_tag(obj, "top-level")?;

    match tag {
        "Fn" => {
            check_keys(
                obj,
                "Fn",
                &["k", "e", "i", "in", "pr", "ef", "fp", "ps", "o", "b"],
                &["md", "req", "ens", "or"],
                &[],
            )?;
            req_u64(obj, "e", "Fn")?;
            req_str(obj, "i", "Fn")?;
            req_str(obj, "in", "Fn")?;
            validate_provenance(req_val(obj, "pr", "Fn")?)?;
            validate_str_array(req_val(obj, "ef", "Fn")?, "Fn.ef")?;
            req_str(obj, "fp", "Fn")?;
            if let Some(md) = obj.get("md") {
                as_u64(md, "Fn.md")?;
            }
            validate_param_array(req_val(obj, "ps", "Fn")?, "Fn.ps")?;
            validate_param(req_val(obj, "o", "Fn")?, "Fn.o")?;
            if let Some(req) = obj.get("req") {
                validate_expr_array(req, "Fn.req", 1)?;
            }
            if let Some(ens) = obj.get("ens") {
                validate_expr_array(ens, "Fn.ens", 1)?;
            }
            if let Some(or_expr) = obj.get("or") {
                validate_expr(or_expr, "Fn.or", 1)?;
            }
            validate_expr(req_val(obj, "b", "Fn")?, "Fn.b", 1)?;
            Ok(())
        }
        "Ext" => {
            check_keys(
                obj,
                "Ext",
                &[
                    "k", "e", "i", "in", "pr", "ef", "ab", "li", "sv", "sy", "tr", "df", "mx",
                    "vz", "ps", "o",
                ],
                &[],
                &["df"],
            )?;
            req_u64(obj, "e", "Ext")?;
            req_str(obj, "i", "Ext")?;
            req_str(obj, "in", "Ext")?;
            validate_provenance(req_val(obj, "pr", "Ext")?)?;
            validate_str_array(req_val(obj, "ef", "Ext")?, "Ext.ef")?;
            req_str(obj, "ab", "Ext")?;
            req_str(obj, "li", "Ext")?;
            req_str(obj, "sv", "Ext")?;
            req_str(obj, "sy", "Ext")?;
            req_str(obj, "tr", "Ext")?;
            if !req_val(obj, "df", "Ext")?.is_null() {
                return Err("Ext.df must be null".to_owned());
            }
            req_bool(obj, "mx", "Ext")?;
            req_bool(obj, "vz", "Ext")?;
            validate_param_array(req_val(obj, "ps", "Ext")?, "Ext.ps")?;
            validate_param(req_val(obj, "o", "Ext")?, "Ext.o")?;
            Ok(())
        }
        "St" => {
            check_keys(
                obj,
                "St",
                &["k", "e", "i", "in", "pr", "ef", "al", "fs"],
                &[],
                &[],
            )?;
            req_u64(obj, "e", "St")?;
            req_str(obj, "i", "St")?;
            req_str(obj, "in", "St")?;
            validate_provenance(req_val(obj, "pr", "St")?)?;
            validate_str_array(req_val(obj, "ef", "St")?, "St.ef")?;
            req_u64(obj, "al", "St")?;
            validate_param_array(req_val(obj, "fs", "St")?, "St.fs")?;
            Ok(())
        }
        "En" => {
            check_keys(
                obj,
                "En",
                &["k", "e", "i", "in", "pr", "ef", "tt", "ex", "vs"],
                &[],
                &[],
            )?;
            req_u64(obj, "e", "En")?;
            req_str(obj, "i", "En")?;
            req_str(obj, "in", "En")?;
            validate_provenance(req_val(obj, "pr", "En")?)?;
            validate_str_array(req_val(obj, "ef", "En")?, "En.ef")?;
            req_str(obj, "tt", "En")?;
            req_bool(obj, "ex", "En")?;
            let vs = req_val(obj, "vs", "En")?
                .as_array()
                .ok_or_else(|| "En.vs must be an array".to_owned())?;
            for (idx, v) in vs.iter().enumerate() {
                let ctx = format!("En.vs[{idx}]");
                let vobj = v
                    .as_object()
                    .ok_or_else(|| format!("{ctx} must be an object"))?;
                check_keys(vobj, &ctx, &["n", "tg"], &["pl"], &[])?;
                req_str(vobj, "n", &ctx)?;
                req_i64(vobj, "tg", &ctx)?;
                if let Some(pl) = vobj.get("pl") {
                    as_str(pl, &format!("{ctx}.pl"))?;
                }
            }
            Ok(())
        }
        other => Err(format!("unknown top-level tag '{other}'")),
    }
}

fn validate_provenance(val: &Value) -> Result<(), String> {
    let obj = val
        .as_object()
        .ok_or_else(|| "pr must be an object".to_owned())?;
    check_keys(obj, "pr", &["a", "e", "t"], &[], &[])?;
    req_str(obj, "a", "pr")?;
    req_u64(obj, "e", "pr")?;
    req_str(obj, "t", "pr")?;
    Ok(())
}

fn validate_param(val: &Value, ctx: &str) -> Result<(), String> {
    let obj = val
        .as_object()
        .ok_or_else(|| format!("{ctx} must be an object"))?;
    check_keys(obj, ctx, &["n", "t"], &[], &[])?;
    req_str(obj, "n", ctx)?;
    req_str(obj, "t", ctx)?;
    Ok(())
}

fn validate_param_array(val: &Value, ctx: &str) -> Result<(), String> {
    let arr = val
        .as_array()
        .ok_or_else(|| format!("{ctx} must be an array"))?;
    for (idx, item) in arr.iter().enumerate() {
        validate_param(item, &format!("{ctx}[{idx}]"))?;
    }
    Ok(())
}

fn validate_str_array(val: &Value, ctx: &str) -> Result<(), String> {
    let arr = val
        .as_array()
        .ok_or_else(|| format!("{ctx} must be an array"))?;
    for (idx, item) in arr.iter().enumerate() {
        as_str(item, &format!("{ctx}[{idx}]"))?;
    }
    Ok(())
}

fn validate_scalar_lit(val: &Value, ctx: &str) -> Result<(), String> {
    let obj = val
        .as_object()
        .ok_or_else(|| format!("{ctx} must be an object"))?;
    let ty = req_str(obj, "t", ctx)?;
    if INT_SCALAR_TAGS.contains(&ty) {
        check_keys(obj, ctx, &["t", "v"], &[], &[])?;
        if ty.starts_with('u') {
            req_u64(obj, "v", ctx)?;
        } else {
            req_i64(obj, "v", ctx)?;
        }
        Ok(())
    } else if FLOAT_SCALAR_TAGS.contains(&ty) {
        check_keys(obj, ctx, &["t", "b"], &[], &[])?;
        req_u64(obj, "b", ctx)?;
        Ok(())
    } else if ty == "bool" {
        check_keys(obj, ctx, &["t", "v"], &[], &[])?;
        req_bool(obj, "v", ctx)?;
        Ok(())
    } else {
        Err(format!("{ctx}: unknown scalar literal type '{ty}'"))
    }
}

fn validate_pattern(val: &Value, ctx: &str, depth: usize) -> Result<(), String> {
    if depth > MAX_VALIDATE_DEPTH {
        return Err(format!("{ctx}: max validation depth exceeded"));
    }
    let obj = val
        .as_object()
        .ok_or_else(|| format!("{ctx} must be an object"))?;
    let tag = req_tag(obj, ctx)?;
    match tag {
        "W" => check_keys(obj, ctx, &["k"], &[], &[]),
        "B" => {
            check_keys(obj, ctx, &["k", "n"], &[], &[])?;
            req_str(obj, "n", ctx)?;
            Ok(())
        }
        "Lt" => {
            check_keys(obj, ctx, &["k", "l"], &[], &[])?;
            validate_scalar_lit(req_val(obj, "l", ctx)?, &format!("{ctx}.l"))
        }
        "En" => {
            check_keys(obj, ctx, &["k", "id", "v"], &["p"], &[])?;
            req_str(obj, "id", ctx)?;
            req_str(obj, "v", ctx)?;
            if let Some(p) = obj.get("p") {
                validate_pattern(p, &format!("{ctx}.p"), depth + 1)?;
            }
            Ok(())
        }
        other => Err(format!("{ctx}: unknown pattern tag '{other}'")),
    }
}

fn validate_expr_array(val: &Value, ctx: &str, depth: usize) -> Result<(), String> {
    let arr = val
        .as_array()
        .ok_or_else(|| format!("{ctx} must be an array"))?;
    for (idx, item) in arr.iter().enumerate() {
        validate_expr(item, &format!("{ctx}[{idx}]"), depth)?;
    }
    Ok(())
}

fn validate_expr(val: &Value, ctx: &str, depth: usize) -> Result<(), String> {
    if depth > MAX_VALIDATE_DEPTH {
        return Err(format!("{ctx}: max validation depth exceeded"));
    }
    let obj = val
        .as_object()
        .ok_or_else(|| format!("{ctx} must be an object"))?;
    let tag = req_tag(obj, ctx)?;
    let next = depth + 1;

    match tag {
        "U" | "Br" | "Co" | "Ur" => check_keys(obj, ctx, &["k"], &[], &[]),
        "R" => {
            check_keys(obj, ctx, &["k", "n"], &[], &[])?;
            req_str(obj, "n", ctx)?;
            Ok(())
        }
        "Lt" => {
            check_keys(obj, ctx, &["k", "l"], &[], &[])?;
            validate_scalar_lit(req_val(obj, "l", ctx)?, &format!("{ctx}.l"))
        }
        "Bl" => {
            check_keys(obj, ctx, &["k", "v"], &[], &[])?;
            let arr = req_val(obj, "v", ctx)?
                .as_array()
                .ok_or_else(|| format!("{ctx}.v must be an array"))?;
            for (idx, item) in arr.iter().enumerate() {
                let n = as_u64(item, &format!("{ctx}.v[{idx}]"))?;
                if n > 255 {
                    return Err(format!("{ctx}.v[{idx}] must be in 0..=255"));
                }
            }
            Ok(())
        }
        "Ar" => {
            check_keys(obj, ctx, &["k", "t", "n", "es"], &[], &[])?;
            req_str(obj, "t", ctx)?;
            req_u64(obj, "n", ctx)?;
            validate_expr_array(req_val(obj, "es", ctx)?, &format!("{ctx}.es"), next)
        }
        "C" => {
            check_keys(obj, ctx, &["k", "f", "as"], &["rt"], &[])?;
            req_str(obj, "f", ctx)?;
            validate_expr_array(req_val(obj, "as", ctx)?, &format!("{ctx}.as"), next)?;
            if let Some(rt) = obj.get("rt") {
                as_str(rt, &format!("{ctx}.rt"))?;
            }
            Ok(())
        }
        "Sv" => {
            if obj.contains_key("op") {
                check_keys(obj, ctx, &["k", "op", "t", "l", "as"], &["rn", "ov"], &[])?;
                let op = req_str(obj, "op", ctx)?;
                if !SIMD_OPS.contains(&op) {
                    return Err(format!("{ctx}: unknown SIMD op '{op}'"));
                }
                req_str(obj, "t", ctx)?;
                let lanes = req_u64(obj, "l", ctx)?;
                if !SIMD_LANES.contains(&lanes) {
                    return Err(format!("{ctx}: invalid SIMD lane count {lanes}"));
                }
                validate_expr_array(req_val(obj, "as", ctx)?, &format!("{ctx}.as"), next)?;
                if let Some(rn) = obj.get("rn") {
                    as_str(rn, &format!("{ctx}.rn"))?;
                }
                if let Some(ov) = obj.get("ov") {
                    as_str(ov, &format!("{ctx}.ov"))?;
                }
                Ok(())
            } else {
                check_keys(obj, ctx, &["k", "b", "o", "n", "m"], &["t"], &[])?;
                validate_expr(req_val(obj, "b", ctx)?, &format!("{ctx}.b"), next)?;
                validate_expr(req_val(obj, "o", ctx)?, &format!("{ctx}.o"), next)?;
                validate_expr(req_val(obj, "n", ctx)?, &format!("{ctx}.n"), next)?;
                req_bool(obj, "m", ctx)?;
                if let Some(t) = obj.get("t") {
                    as_str(t, &format!("{ctx}.t"))?;
                }
                Ok(())
            }
        }
        "Al" => {
            check_keys(obj, ctx, &["k", "op", "t", "as"], &["ov", "rn"], &[])?;
            req_str(obj, "op", ctx)?;
            req_str(obj, "t", ctx)?;
            validate_expr_array(req_val(obj, "as", ctx)?, &format!("{ctx}.as"), next)?;
            if let Some(ov) = obj.get("ov") {
                as_str(ov, &format!("{ctx}.ov"))?;
            }
            if let Some(rn) = obj.get("rn") {
                as_str(rn, &format!("{ctx}.rn"))?;
            }
            Ok(())
        }
        "If" => {
            check_keys(obj, ctx, &["k", "c", "th"], &["el"], &[])?;
            validate_expr(req_val(obj, "c", ctx)?, &format!("{ctx}.c"), next)?;
            validate_expr(req_val(obj, "th", ctx)?, &format!("{ctx}.th"), next)?;
            if let Some(el) = obj.get("el") {
                validate_expr(el, &format!("{ctx}.el"), next)?;
            }
            Ok(())
        }
        "L" => {
            check_keys(obj, ctx, &["k", "n", "m", "t", "v", "b"], &[], &[])?;
            req_str(obj, "n", ctx)?;
            req_bool(obj, "m", ctx)?;
            req_str(obj, "t", ctx)?;
            validate_expr(req_val(obj, "v", ctx)?, &format!("{ctx}.v"), next)?;
            validate_expr(req_val(obj, "b", ctx)?, &format!("{ctx}.b"), next)
        }
        "Rt" => {
            check_keys(obj, ctx, &["k", "v"], &[], &[])?;
            validate_expr(req_val(obj, "v", ctx)?, &format!("{ctx}.v"), next)
        }
        "Sq" => {
            check_keys(obj, ctx, &["k", "ss"], &["tl"], &[])?;
            validate_expr_array(req_val(obj, "ss", ctx)?, &format!("{ctx}.ss"), next)?;
            if let Some(tl) = obj.get("tl") {
                validate_expr(tl, &format!("{ctx}.tl"), next)?;
            }
            Ok(())
        }
        "Sl" => {
            check_keys(obj, ctx, &["k", "id", "fs"], &[], &[])?;
            req_str(obj, "id", ctx)?;
            let fs = req_val(obj, "fs", ctx)?
                .as_array()
                .ok_or_else(|| format!("{ctx}.fs must be an array"))?;
            for (idx, item) in fs.iter().enumerate() {
                let fctx = format!("{ctx}.fs[{idx}]");
                let pair = item
                    .as_array()
                    .ok_or_else(|| format!("{fctx} must be a [name, expr] pair"))?;
                if pair.len() != 2 {
                    return Err(format!("{fctx} must have exactly 2 elements"));
                }
                as_str(&pair[0], &format!("{fctx}[0]"))?;
                validate_expr(&pair[1], &format!("{fctx}[1]"), next)?;
            }
            Ok(())
        }
        "Fd" => {
            check_keys(obj, ctx, &["k", "b", "n"], &[], &[])?;
            validate_expr(req_val(obj, "b", ctx)?, &format!("{ctx}.b"), next)?;
            req_str(obj, "n", ctx)?;
            Ok(())
        }
        "El" => {
            check_keys(obj, ctx, &["k", "id", "v"], &["p"], &[])?;
            req_str(obj, "id", ctx)?;
            req_str(obj, "v", ctx)?;
            if let Some(p) = obj.get("p") {
                validate_expr(p, &format!("{ctx}.p"), next)?;
            }
            Ok(())
        }
        "X" => {
            check_keys(obj, ctx, &["k", "s", "as"], &[], &[])?;
            validate_expr(req_val(obj, "s", ctx)?, &format!("{ctx}.s"), next)?;
            let arms = req_val(obj, "as", ctx)?
                .as_array()
                .ok_or_else(|| format!("{ctx}.as must be an array"))?;
            for (idx, arm) in arms.iter().enumerate() {
                let actx = format!("{ctx}.as[{idx}]");
                let aobj = arm
                    .as_object()
                    .ok_or_else(|| format!("{actx} must be an object"))?;
                check_keys(aobj, &actx, &["p", "b"], &[], &[])?;
                validate_pattern(req_val(aobj, "p", &actx)?, &format!("{actx}.p"), next)?;
                validate_expr(req_val(aobj, "b", &actx)?, &format!("{actx}.b"), next)?;
            }
            Ok(())
        }
        "Ig" => {
            check_keys(obj, ctx, &["k", "b", "i", "t"], &[], &[])?;
            validate_expr(req_val(obj, "b", ctx)?, &format!("{ctx}.b"), next)?;
            validate_expr(req_val(obj, "i", ctx)?, &format!("{ctx}.i"), next)?;
            req_str(obj, "t", ctx)?;
            Ok(())
        }
        "Sm" => {
            check_keys(obj, ctx, &["k", "tg", "v", "b"], &["f", "i"], &[])?;
            req_str(obj, "tg", ctx)?;
            if let Some(f) = obj.get("f") {
                as_str(f, &format!("{ctx}.f"))?;
            }
            if let Some(i) = obj.get("i") {
                validate_expr(i, &format!("{ctx}.i"), next)?;
            }
            validate_expr(req_val(obj, "v", ctx)?, &format!("{ctx}.v"), next)?;
            validate_expr(req_val(obj, "b", ctx)?, &format!("{ctx}.b"), next)
        }
        "Fr" => {
            check_keys(
                obj,
                ctx,
                &["k", "vr", "t", "st", "en", "b"],
                &["sp", "un", "iv", "dc"],
                &[],
            )?;
            req_str(obj, "vr", ctx)?;
            req_str(obj, "t", ctx)?;
            validate_expr(req_val(obj, "st", ctx)?, &format!("{ctx}.st"), next)?;
            validate_expr(req_val(obj, "en", ctx)?, &format!("{ctx}.en"), next)?;
            if let Some(sp) = obj.get("sp") {
                validate_expr(sp, &format!("{ctx}.sp"), next)?;
            }
            if let Some(un) = obj.get("un") {
                let n = as_u64(un, &format!("{ctx}.un"))?;
                if n < 1 {
                    return Err(format!("{ctx}.un must be >= 1"));
                }
            }
            if let Some(iv) = obj.get("iv") {
                validate_expr(iv, &format!("{ctx}.iv"), next)?;
            }
            if let Some(dc) = obj.get("dc") {
                validate_expr(dc, &format!("{ctx}.dc"), next)?;
            }
            validate_expr(req_val(obj, "b", ctx)?, &format!("{ctx}.b"), next)
        }
        "Wh" => {
            check_keys(obj, ctx, &["k", "mi", "dc", "c", "b"], &["iv"], &[])?;
            let mi = req_u64(obj, "mi", ctx)?;
            if mi < 1 {
                return Err(format!("{ctx}.mi must be >= 1"));
            }
            if let Some(iv) = obj.get("iv") {
                validate_expr(iv, &format!("{ctx}.iv"), next)?;
            }
            validate_expr(req_val(obj, "dc", ctx)?, &format!("{ctx}.dc"), next)?;
            validate_expr(req_val(obj, "c", ctx)?, &format!("{ctx}.c"), next)?;
            validate_expr(req_val(obj, "b", ctx)?, &format!("{ctx}.b"), next)
        }
        "As" => {
            check_keys(obj, ctx, &["k", "e"], &[], &[])?;
            validate_expr(req_val(obj, "e", ctx)?, &format!("{ctx}.e"), next)
        }
        other => Err(format!("{ctx}: unknown expression tag '{other}'")),
    }
}

fn check_keys(
    obj: &Map<String, Value>,
    ctx: &str,
    required: &[&str],
    optional: &[&str],
    nullable: &[&str],
) -> Result<(), String> {
    for &req in required {
        if !obj.contains_key(req) {
            return Err(format!("{ctx}: missing required property '{req}'"));
        }
    }
    for (k, v) in obj {
        let key = k.as_str();
        if !required.contains(&key) && !optional.contains(&key) {
            return Err(format!("{ctx}: unknown property '{key}'"));
        }
        if v.is_null() && !nullable.contains(&key) {
            return Err(format!("{ctx}: property '{key}' must not be null"));
        }
    }
    Ok(())
}

fn req_tag<'a>(obj: &'a Map<String, Value>, ctx: &str) -> Result<&'a str, String> {
    let val = obj
        .get("k")
        .ok_or_else(|| format!("{ctx}: missing required tag 'k'"))?;
    as_str(val, &format!("{ctx}.k"))
}

fn req_val<'a>(obj: &'a Map<String, Value>, key: &str, ctx: &str) -> Result<&'a Value, String> {
    obj.get(key)
        .ok_or_else(|| format!("{ctx}: missing required property '{key}'"))
}

fn req_str<'a>(obj: &'a Map<String, Value>, key: &str, ctx: &str) -> Result<&'a str, String> {
    as_str(req_val(obj, key, ctx)?, &format!("{ctx}.{key}"))
}

fn req_bool(obj: &Map<String, Value>, key: &str, ctx: &str) -> Result<bool, String> {
    req_val(obj, key, ctx)?
        .as_bool()
        .ok_or_else(|| format!("{ctx}.{key} must be a boolean"))
}

fn req_u64(obj: &Map<String, Value>, key: &str, ctx: &str) -> Result<u64, String> {
    as_u64(req_val(obj, key, ctx)?, &format!("{ctx}.{key}"))
}

fn req_i64(obj: &Map<String, Value>, key: &str, ctx: &str) -> Result<i64, String> {
    req_val(obj, key, ctx)?
        .as_i64()
        .ok_or_else(|| format!("{ctx}.{key} must be an integer"))
}

fn as_str<'a>(val: &'a Value, ctx: &str) -> Result<&'a str, String> {
    val.as_str()
        .ok_or_else(|| format!("{ctx} must be a string"))
}

fn as_u64(val: &Value, ctx: &str) -> Result<u64, String> {
    val.as_u64()
        .ok_or_else(|| format!("{ctx} must be a non-negative integer"))
}

/// Run line-delimited JSON-RPC 2.0 MCP server on stdin/stdout.
pub fn run_stdio_mcp_server() -> Result<(), String> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();

    for line_res in stdin.lock().lines() {
        let line = line_res.map_err(|e| format!("stdin read error: {e}"))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let response = match serde_json::from_str::<Value>(trimmed) {
            Ok(msg) => handle_jsonrpc_message(&msg),
            Err(e) => Some(jsonrpc_error(Value::Null, -32700, &format!("parse error: {e}"))),
        };
        if let Some(resp) = response {
            let encoded =
                serde_json::to_string(&resp).map_err(|e| format!("stdout encode error: {e}"))?;
            writeln!(out, "{encoded}").map_err(|e| format!("stdout write error: {e}"))?;
            out.flush().map_err(|e| format!("stdout flush error: {e}"))?;
        }
    }
    Ok(())
}

fn handle_jsonrpc_message(msg: &Value) -> Option<Value> {
    let obj = match msg.as_object() {
        Some(o) => o,
        None => {
            return Some(jsonrpc_error(
                Value::Null,
                -32600,
                "invalid request: expected JSON object",
            ));
        }
    };

    let id = obj.get("id").cloned();
    if let Some(ver) = obj.get("jsonrpc") {
        if ver.as_str() != Some("2.0") {
            return Some(jsonrpc_error(
                id.unwrap_or(Value::Null),
                -32600,
                "invalid request: jsonrpc must be \"2.0\"",
            ));
        }
    }

    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        return Some(jsonrpc_error(
            id.unwrap_or(Value::Null),
            -32600,
            "invalid request: missing method",
        ));
    };

    // Notifications carry no `id` and never emit a response.
    if method == "notifications/initialized" || id.is_none() {
        return None;
    }
    let req_id = id.unwrap_or(Value::Null);
    let params = obj.get("params").unwrap_or(&Value::Null);

    match method {
        "initialize" => Some(jsonrpc_result(
            req_id,
            json!({
                "protocolVersion": "2024-11-05",
                "capabilities": { "tools": {} },
                "serverInfo": {
                    "name": "aion-mcp",
                    "version": "0.2.0"
                }
            }),
        )),
        "ping" => Some(jsonrpc_result(req_id, json!({}))),
        "tools/list" => Some(jsonrpc_result(req_id, json!({ "tools": list_tools() }))),
        "tools/call" => Some(handle_tools_call(req_id, params)),
        other => Some(jsonrpc_error(
            req_id,
            -32601,
            &format!("method not found: {other}"),
        )),
    }
}

fn list_tools() -> Value {
    json!([
        {
            "name": "aion_schema",
            "description": "Return the strict Draft 2020-12 JSON Schema for canonical B2-obj AST nodes.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        },
        {
            "name": "aion_parse_and_hash",
            "description": "Parse .aion source text and return canonical formatted source plus 4-way BLAKE3-256 hashes.",
            "inputSchema": {
                "type": "object",
                "required": ["aion"],
                "properties": {
                    "aion": { "type": "string" }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "aion_verify_node",
            "description": "Run aion_verify::verify_module on .aion source text using /opt/aion-build/verify.",
            "inputSchema": {
                "type": "object",
                "required": ["aion"],
                "properties": {
                    "aion": { "type": "string" },
                    "esbmc_timeout_ms": { "type": "integer", "minimum": 1 },
                    "run_esbmc": { "type": "boolean" },
                    "run_fuzz_fallback": { "type": "boolean" },
                    "run_shadow_rustc": { "type": "boolean" }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "aion_apply_specialist_edit",
            "description": "Validate and apply an agent edit with cryptographic contract/oracle locking for specialist role.",
            "inputSchema": {
                "type": "object",
                "required": ["old_aion", "new_aion", "role"],
                "properties": {
                    "old_aion": { "type": "string" },
                    "new_aion": { "type": "string" },
                    "role": { "enum": ["architect", "specialist", "breaker"] }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "aion_validate_b2",
            "description": "Strictly validate a canonical B2-obj JSON AST object against the Draft 2020-12 schema rules.",
            "inputSchema": {
                "type": "object",
                "required": ["node"],
                "properties": {
                    "node": { "type": "object" }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "aion_decode_b2",
            "description": "Validate and decode a canonical B2-obj JSON AST object into canonical C1t_cc .aion text.",
            "inputSchema": {
                "type": "object",
                "required": ["node"],
                "properties": {
                    "node": { "type": "object" }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "aion_emit_view",
            "description": "Project .aion source text into cpp23, rust, cuda, or slang view source.",
            "inputSchema": {
                "type": "object",
                "required": ["aion", "lang"],
                "properties": {
                    "aion": { "type": "string" },
                    "lang": { "enum": ["cpp23", "rust", "cuda", "slang"] },
                    "tier": { "enum": [1, 2] }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "aion_query_idioms",
            "description": "Query verified AION idioms by intent signature, id, or AST pattern with optional target silicon filter.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": { "type": "string" },
                    "silicon": { "type": "string" },
                    "extra_path": { "type": "string" }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "aion_route_module",
            "description": "Analyze AION C1t_cc source with the deterministic Roofline CPU/GPU router (AVX-512 vs RTX 5090 sm_120).",
            "inputSchema": {
                "type": "object",
                "required": ["source"],
                "properties": {
                    "source": { "type": "string" },
                    "working_set_bytes": { "type": "integer", "minimum": 0 },
                    "residency": { "enum": ["host", "vram", "cold"] },
                    "gpu_saturated": { "type": "boolean" }
                },
                "additionalProperties": false
            }
        }
    ])
}

fn handle_tools_call(req_id: Value, params: &Value) -> Value {
    let Some(pobj) = params.as_object() else {
        return jsonrpc_error(req_id, -32602, "invalid params: expected object");
    };
    let Some(name) = pobj.get("name").and_then(Value::as_str) else {
        return jsonrpc_error(req_id, -32602, "invalid params: missing tool name");
    };
    let args = pobj.get("arguments").unwrap_or(&Value::Null);

    let outcome = match name {
        "aion_schema" => serde_json::to_string_pretty(&b2_obj_json_schema())
            .map_err(|e| format!("schema serialize error: {e}")),
        "aion_parse_and_hash" => tool_parse_and_hash(args),
        "aion_verify_node" => tool_verify_node(args),
        "aion_apply_specialist_edit" => tool_apply_specialist_edit(args),
        "aion_validate_b2" => tool_validate_b2(args),
        "aion_decode_b2" => tool_decode_b2(args),
        "aion_emit_view" => tool_emit_view(args),
        "aion_query_idioms" => tool_query_idioms(args),
        "aion_route_module" => tool_route_module(args),
        other => {
            return jsonrpc_error(req_id, -32602, &format!("unknown tool: {other}"));
        }
    };

    match outcome {
        Ok(text) => jsonrpc_result(
            req_id,
            json!({
                "content": [{ "type": "text", "text": text }],
                "isError": false
            }),
        ),
        Err(err_text) => jsonrpc_result(
            req_id,
            json!({
                "content": [{ "type": "text", "text": err_text }],
                "isError": true
            }),
        ),
    }
}

fn tool_parse_and_hash(args: &Value) -> Result<String, String> {
    let src = args
        .get("aion")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing string argument 'aion'".to_owned())?;
    let nodes = parse_aion_module(src).map_err(|d| d.to_json_capped())?;
    let formatted = format_aion_module(&nodes);
    let hashes = collect_node_hashes(&nodes);
    serde_json::to_string(&json!({
        "fmt": formatted,
        "hashes": hashes,
    }))
    .map_err(|e| format!("serialize error: {e}"))
}

fn tool_verify_node(args: &Value) -> Result<String, String> {
    let src = args
        .get("aion")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing string argument 'aion'".to_owned())?;
    let nodes = parse_aion_module(src).map_err(|d| d.to_json_capped())?;

    let mut cfg = VerifyConfig::default();
    cfg.work_dir = PathBuf::from(DEFAULT_VERIFY_WORKDIR);
    if let Some(ms) = args.get("esbmc_timeout_ms").and_then(Value::as_u64) {
        cfg.esbmc_timeout_ms = ms;
    }
    if let Some(v) = args.get("run_esbmc").and_then(Value::as_bool) {
        cfg.run_esbmc = v;
    }
    if let Some(v) = args.get("run_fuzz_fallback").and_then(Value::as_bool) {
        cfg.run_fuzz_fallback = v;
    }
    if let Some(v) = args.get("run_shadow_rustc").and_then(Value::as_bool) {
        cfg.run_shadow_rustc = v;
    }

    let report = verify_module(&nodes, &cfg);
    serde_json::to_string(&report).map_err(|e| format!("serialize error: {e}"))
}

fn tool_apply_specialist_edit(args: &Value) -> Result<String, String> {
    let old_src = args
        .get("old_aion")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing string argument 'old_aion'".to_owned())?;
    let new_src = args
        .get("new_aion")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing string argument 'new_aion'".to_owned())?;
    let role = args
        .get("role")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing string argument 'role'".to_owned())?;

    if role != "architect" && role != "specialist" && role != "breaker" {
        return Err(AionDiagnostic {
            error_code: "INVALID_ROLE".to_owned(),
            node_id: String::new(),
            violated_clause_idx: -1,
            minimal_counterexample_inputs: json!({ "role": role }),
            suggested_ast_repair_op: "use_architect_specialist_or_breaker".to_owned(),
        }
        .to_json_capped());
    }

    let old_nodes = parse_aion_module(old_src).map_err(|d| d.to_json_capped())?;
    let new_nodes = parse_aion_module(new_src).map_err(|d| d.to_json_capped())?;

    if role == "specialist" {
        enforce_module_specialist_lock(&old_nodes, &new_nodes)?;
        verify_effect_lattice(&new_nodes).map_err(|d| d.to_json_capped())?;
    } else if role == "architect" {
        verify_effect_lattice(&new_nodes).map_err(|d| d.to_json_capped())?;
    }

    let formatted = format_aion_module(&new_nodes);
    let hashes = collect_node_hashes(&new_nodes);
    serde_json::to_string(&json!({
        "ok": true,
        "role": role,
        "fmt": formatted,
        "hashes": hashes,
    }))
    .map_err(|e| format!("serialize error: {e}"))
}

fn enforce_module_specialist_lock(
    old_nodes: &[TopNode],
    new_nodes: &[TopNode],
) -> Result<(), String> {
    let mut old_seen: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
    for node in old_nodes {
        if !old_seen.insert(node.id()) {
            return Err(AionDiagnostic {
                error_code: "DUPLICATE_NODE_ID".to_owned(),
                node_id: node.id().to_owned(),
                violated_clause_idx: 0,
                minimal_counterexample_inputs: Value::Null,
                suggested_ast_repair_op: "deduplicate_nodes".to_owned(),
            }
            .to_json_capped());
        }
    }
    let mut new_map: BTreeMap<&str, &TopNode> = BTreeMap::new();
    for node in new_nodes {
        if new_map.insert(node.id(), node).is_some() {
            return Err(AionDiagnostic {
                error_code: "DUPLICATE_NODE_ID".to_owned(),
                node_id: node.id().to_owned(),
                violated_clause_idx: 0,
                minimal_counterexample_inputs: Value::Null,
                suggested_ast_repair_op: "deduplicate_nodes".to_owned(),
            }
            .to_json_capped());
        }
    }
    for old_node in old_nodes {
        let Some(new_node) = new_map.get(old_node.id()) else {
            return Err(AionDiagnostic {
                error_code: "CONTRACT_NODE_REMOVED".to_owned(),
                node_id: old_node.id().to_owned(),
                violated_clause_idx: 0,
                minimal_counterexample_inputs: Value::Null,
                suggested_ast_repair_op: "restore_node".to_owned(),
            }
            .to_json_capped());
        };
        verify_specialist_lock(old_node, new_node).map_err(|d| d.to_json_capped())?;
    }
    Ok(())
}

fn tool_validate_b2(args: &Value) -> Result<String, String> {
    let node = args
        .get("node")
        .ok_or_else(|| "missing object argument 'node'".to_owned())?;
    validate_b2_obj(node)?;
    Ok(serde_json::to_string(&json!({ "ok": true }))
        .map_err(|e| format!("serialize error: {e}"))?)
}

fn tool_decode_b2(args: &Value) -> Result<String, String> {
    let node = args
        .get("node")
        .ok_or_else(|| "missing object argument 'node'".to_owned())?;
    validate_b2_obj(node)?;
    let decoded = decode_b2_obj(node).map_err(|d| d.to_json_capped())?;
    Ok(format_aion_node(&decoded))
}

fn tool_emit_view(args: &Value) -> Result<String, String> {
    let src = args
        .get("aion")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing string argument 'aion'".to_owned())?;
    let lang = args
        .get("lang")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing string argument 'lang'".to_owned())?;
    let tier = match args.get("tier") {
        None => CodegenTier::Tier2FuzzSanitized,
        Some(v) => match v.as_u64() {
            Some(1) => CodegenTier::Tier1SmtProved,
            Some(2) => CodegenTier::Tier2FuzzSanitized,
            _ => return Err("invalid argument 'tier' (expected 1 or 2)".to_owned()),
        },
    };

    let nodes = parse_aion_module(src).map_err(|d| d.to_json_capped())?;
    let opts = CodegenOptions {
        default_tier: tier,
        ..CodegenOptions::default()
    };

    match lang {
        "cpp23" => aion_codegen_cpu::emit_cpp23_with_options(&nodes, "mcp_input.aion", &opts),
        "rust" => aion_codegen_cpu::emit_rust(&nodes, "mcp_input.aion", &opts),
        "cuda" => aion_codegen_accel::emit_cuda(&nodes, "mcp_input.aion"),
        "slang" => aion_codegen_accel::emit_slang(&nodes, "mcp_input.aion"),
        other => {
            return Err(format!(
                "unsupported view language: {other} (expected cpp23, rust, cuda, or slang)"
            ));
        }
    }
    .map_err(|d| d.to_json_capped())
}

fn tool_query_idioms(args: &Value) -> Result<String, String> {
    let query = match args.get("query") {
        None | Some(Value::Null) => "",
        Some(v) => v
            .as_str()
            .ok_or_else(|| "argument 'query' must be a string".to_owned())?,
    };
    let silicon = match args.get("silicon") {
        None | Some(Value::Null) => None,
        Some(v) => Some(
            v.as_str()
                .ok_or_else(|| "argument 'silicon' must be a string".to_owned())?,
        ),
    };
    let extra_path = match args.get("extra_path") {
        None | Some(Value::Null) => None,
        Some(v) => Some(
            v.as_str()
                .ok_or_else(|| "argument 'extra_path' must be a string".to_owned())?,
        ),
    };
    let entries = crate::idioms::query_idioms(
        query,
        silicon,
        extra_path.map(std::path::Path::new),
    );
    serde_json::to_string_pretty(&entries).map_err(|e| format!("serialize error: {e}"))
}

fn tool_route_module(args: &Value) -> Result<String, String> {
    let src = args
        .get("source")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing string argument 'source'".to_owned())?;
    let working_set_bytes = match args.get("working_set_bytes") {
        None | Some(Value::Null) => 1_048_576,
        Some(v) => v.as_u64().ok_or_else(|| {
            "argument 'working_set_bytes' must be a non-negative integer".to_owned()
        })?,
    };
    let residency = match args.get("residency") {
        None | Some(Value::Null) => aion_codegen_accel::Residency::Host,
        Some(v) => match v.as_str() {
            Some("host") => aion_codegen_accel::Residency::Host,
            Some("vram") => aion_codegen_accel::Residency::Vram,
            Some("cold") => aion_codegen_accel::Residency::Cold,
            _ => {
                return Err(
                    "invalid argument 'residency' (expected \"host\", \"vram\", or \"cold\")"
                        .to_owned(),
                );
            }
        },
    };
    let gpu_saturated = match args.get("gpu_saturated") {
        None | Some(Value::Null) => false,
        Some(v) => v
            .as_bool()
            .ok_or_else(|| "argument 'gpu_saturated' must be a boolean".to_owned())?,
    };

    let nodes = parse_aion_module(src).map_err(|d| d.to_json_capped())?;
    let decisions =
        aion_codegen_accel::route_module(&nodes, working_set_bytes, residency, gpu_saturated);
    serde_json::to_string(&json!({
        "ok": true,
        "decisions": decisions,
    }))
    .map_err(|e| format!("serialize error: {e}"))
}

fn collect_node_hashes(nodes: &[TopNode]) -> Vec<Value> {
    let mut entries = Vec::with_capacity(nodes.len());
    for node in nodes {
        let h = compute_node_hashes(node);
        entries.push(json!({
            "id": node.id(),
            "contract_hash": h.contract_hash,
            "oracle_hash": h.oracle_hash,
            "body_hash": h.body_hash,
            "policy_hash": h.policy_hash,
        }));
    }
    entries
}

fn jsonrpc_result(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn jsonrpc_error(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use aion_ir::encode_b2_obj;

    const SAMPLE_MODULE: &str = "\
@epoch(1)
@intent(\"Increment bounded signed i32 with overflow-free proof\")
@provenance(human,1,aion.init)
@effects(pure)
@fp(strict)
@requires(alu::and<bool>(alu::ge_s<bool>(x,i32(0)),alu::lt_s<bool>(x,i32(1000))))
@ensures(alu::eq<bool>(out,alu::add<i32>(x,i32(1))[overflow=trap]))
@oracle{alu::add<i32>(x,i32(1))[overflow=trap]}
fn math.safe_inc(x:i32)->out:i32{
  alu::add<i32>(x,i32(1))[overflow=trap]
}

@epoch(1)
@intent(\"Write UTF-8 byte slice to stdout via C ABI\")
@provenance(architect,1,aion.init)
@effects(ffi.external)
extern \"AionAbiV1\" lib(aion_std_io,\"^1.0.0\") sym(\"aion_write_stdout\") trampoline(noexcept_catch_status) fn io.write_stdout(msg:Slice<u8>)->rc:i32;

@epoch(1)
@intent(\"2D point\")
@provenance(human,1,aion.init)
@effects(pure)
struct geom.Pt align(8){
  x:f32,
  y:f32,
}

@epoch(1)
@intent(\"Simple enum\")
@provenance(human,1,aion.init)
@effects(pure)
enum geom.Kind:u8{
  A=0,
  B(u32)=1,
}
";

    fn assert_no_additional_props(val: &Value, path: &str) {
        if let Some(obj) = val.as_object() {
            if obj.get("type").and_then(Value::as_str) == Some("object") {
                assert_eq!(
                    obj.get("additionalProperties"),
                    Some(&Value::Bool(false)),
                    "missing additionalProperties: false at {path}"
                );
            }
            for (k, v) in obj {
                assert_no_additional_props(v, &format!("{path}.{k}"));
            }
        } else if let Some(arr) = val.as_array() {
            for (idx, item) in arr.iter().enumerate() {
                assert_no_additional_props(item, &format!("{path}[{idx}]"));
            }
        }
    }

    fn count_key_recursive(val: &Value, target: &str) -> usize {
        match val {
            Value::Object(map) => {
                let here = usize::from(map.contains_key(target));
                here + map
                    .values()
                    .map(|v| count_key_recursive(v, target))
                    .sum::<usize>()
            }
            Value::Array(arr) => arr
                .iter()
                .map(|v| count_key_recursive(v, target))
                .sum(),
            _ => 0,
        }
    }

    #[test]
    fn schema_is_strict_draft_2020_12() {
        let schema = b2_obj_json_schema();
        assert_eq!(
            schema["$schema"],
            "https://json-schema.org/draft/2020-12/schema"
        );
        let defs = schema["$defs"].as_object().expect("$defs object");
        for required in [
            "TopFn",
            "TopExt",
            "TopSt",
            "TopEn",
            "ExprLet",
            "ExprIf",
            "ExprReturn",
            "ExprBreak",
            "ExprContinue",
            "ExprWhile",
            "ExprForRange",
            "ExprAssert",
            "ExprUnreachable",
            "ExprMatch",
            "ExprSetMut",
            "ExprIndexGet",
            "ExprField",
            "ExprStructLit",
            "ExprEnumLit",
            "ExprSliceView",
            "ExprSimdLaneOp",
        ] {
            assert!(defs.contains_key(required), "missing $defs.{required}");
        }
        assert_no_additional_props(&schema, "$");
    }

    #[test]
    fn llg_schema_replaces_one_of_with_any_of() {
        let draft_schema = b2_obj_json_schema();
        let orig_one_of = count_key_recursive(&draft_schema, "oneOf");
        assert!(
            orig_one_of > 0,
            "expected Draft 2020-12 schema to contain oneOf"
        );

        let llg_schema = b2_obj_llg_schema();
        assert_eq!(
            count_key_recursive(&llg_schema, "oneOf"),
            0,
            "llguidance schema must not contain any oneOf keys"
        );
        assert_eq!(
            count_key_recursive(&llg_schema, "anyOf"),
            orig_one_of,
            "expected every oneOf to be converted to anyOf"
        );
        assert_no_additional_props(&llg_schema, "$");
    }

    #[test]
    fn validate_b2_obj_accepts_valid_nodes_and_simd_sv() {
        let nodes = parse_aion_module(SAMPLE_MODULE).expect("sample parses");
        for node in &nodes {
            let b2 = encode_b2_obj(node);
            validate_b2_obj(&b2).unwrap_or_else(|e| panic!("node {} failed: {e}", node.id()));
        }

        let mut fn_with_simd = encode_b2_obj(&nodes[0]);
        fn_with_simd["b"] = json!({
            "k": "Sv",
            "op": "vfma",
            "t": "f32",
            "l": 16,
            "as": [
                { "k": "R", "n": "a" },
                { "k": "R", "n": "b" },
                { "k": "R", "n": "c" }
            ],
            "rn": "rn"
        });
        assert!(validate_b2_obj(&fn_with_simd).is_ok());

        let mut fn_with_slice = encode_b2_obj(&nodes[0]);
        fn_with_slice["b"] = json!({
            "k": "Sv",
            "b": { "k": "R", "n": "arr" },
            "o": { "k": "Lt", "l": { "t": "u32", "v": 0 } },
            "n": { "k": "Lt", "l": { "t": "u32", "v": 4 } },
            "m": false,
            "t": "f32"
        });
        assert!(validate_b2_obj(&fn_with_slice).is_ok());
    }

    #[test]
    fn validate_b2_obj_rejects_bad_tags_extra_keys_and_nulls() {
        let nodes = parse_aion_module(SAMPLE_MODULE).expect("sample parses");
        let valid_fn = encode_b2_obj(&nodes[0]);

        let mut missing_k = valid_fn.clone();
        missing_k.as_object_mut().unwrap().remove("k");
        assert!(validate_b2_obj(&missing_k).is_err());

        let mut bad_top_tag = valid_fn.clone();
        bad_top_tag["k"] = json!("Unknown");
        assert!(validate_b2_obj(&bad_top_tag).is_err());

        let mut bad_expr_tag = valid_fn.clone();
        bad_expr_tag["b"] = json!({ "k": "Nope" });
        assert!(validate_b2_obj(&bad_expr_tag).is_err());

        let mut extra_key = valid_fn.clone();
        extra_key["extra"] = json!(123);
        assert!(validate_b2_obj(&extra_key).is_err());

        let mut null_optional = valid_fn.clone();
        null_optional["md"] = Value::Null;
        assert!(validate_b2_obj(&null_optional).is_err());

        let mut null_expr_opt = valid_fn.clone();
        null_expr_opt["b"] = json!({
            "k": "Sv",
            "op": "vsplat",
            "t": "f32",
            "l": 16,
            "as": [{ "k": "R", "n": "x" }],
            "rn": null
        });
        assert!(validate_b2_obj(&null_expr_opt).is_err());

        let mut bad_simd_lanes = valid_fn;
        bad_simd_lanes["b"] = json!({
            "k": "Sv",
            "op": "vsplat",
            "t": "f32",
            "l": 12,
            "as": [{ "k": "R", "n": "x" }]
        });
        assert!(validate_b2_obj(&bad_simd_lanes).is_err());
    }

    #[test]
    fn specialist_edit_locks_contract_and_oracle_but_allows_body() {
        let old_src = "\
@epoch(1)
@intent(\"Increment bounded signed i32\")
@provenance(human,1,aion.init)
@effects(pure)
@fp(strict)
@requires(alu::ge_s<bool>(x,i32(0)))
@ensures(alu::eq<bool>(out,alu::add<i32>(x,i32(1))[overflow=trap]))
@oracle{alu::add<i32>(x,i32(1))[overflow=trap]}
fn math.safe_inc(x:i32)->out:i32{
  alu::add<i32>(x,i32(1))[overflow=trap]
}
";
        let body_only = old_src.replace(
            "  alu::add<i32>(x,i32(1))[overflow=trap]",
            "  let one:i32=i32(1);\n  alu::add<i32>(x,one)[overflow=trap]",
        );
        let ok_res = tool_apply_specialist_edit(&json!({
            "old_aion": old_src,
            "new_aion": body_only,
            "role": "specialist"
        }))
        .expect("body-only specialist edit accepted");
        let parsed: Value = serde_json::from_str(&ok_res).expect("valid json");
        assert_eq!(parsed["ok"], true);

        let contract_tamper = old_src.replace("@effects(pure)", "@effects(io.fs)");
        let err_str = tool_apply_specialist_edit(&json!({
            "old_aion": old_src,
            "new_aion": contract_tamper,
            "role": "specialist"
        }))
        .expect_err("contract tampering must be rejected");
        assert!(err_str.len() <= 250, "diagnostic len was {}", err_str.len());
        let diag: Value = serde_json::from_str(&err_str).expect("valid diagnostic json");
        assert_eq!(diag["error_code"], "CONTRACT_HASH_MISMATCH");

        let oracle_tamper = old_src.replace(
            "@oracle{alu::add<i32>(x,i32(1))[overflow=trap]}",
            "@oracle{alu::add<i32>(x,i32(2))[overflow=trap]}",
        );
        let oerr = tool_apply_specialist_edit(&json!({
            "old_aion": old_src,
            "new_aion": oracle_tamper,
            "role": "specialist"
        }))
        .expect_err("oracle tampering must be rejected");
        assert!(oerr.len() <= 250, "diagnostic len was {}", oerr.len());
        let odiag: Value = serde_json::from_str(&oerr).expect("valid diagnostic json");
        assert_eq!(odiag["error_code"], "ORACLE_HASH_MISMATCH");

        let arch_res = tool_apply_specialist_edit(&json!({
            "old_aion": old_src,
            "new_aion": contract_tamper,
            "role": "architect"
        }));
        assert!(arch_res.is_ok());
    }

    #[test]
    fn jsonrpc_initialize_tools_list_and_call() {
        let init_resp = handle_jsonrpc_message(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {}
        }))
        .expect("initialize returns response");
        assert_eq!(init_resp["jsonrpc"], "2.0");
        assert_eq!(init_resp["id"], 1);
        assert_eq!(init_resp["result"]["serverInfo"]["name"], "aion-mcp");

        let notif_resp = handle_jsonrpc_message(&json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }));
        assert!(notif_resp.is_none());

        let list_resp = handle_jsonrpc_message(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list"
        }))
        .expect("tools/list returns response");
        let tools = list_resp["result"]["tools"]
            .as_array()
            .expect("tools array");
        let names: Vec<&str> = tools
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert_eq!(tools.len(), 9);
        for expected in [
            "aion_schema",
            "aion_parse_and_hash",
            "aion_verify_node",
            "aion_apply_specialist_edit",
            "aion_validate_b2",
            "aion_decode_b2",
            "aion_emit_view",
            "aion_query_idioms",
            "aion_route_module",
        ] {
            assert!(names.contains(&expected), "missing tool {expected}");
        }

        let idioms_resp = handle_jsonrpc_message(&json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "aion_query_idioms",
                "arguments": { "query": "avx512", "silicon": "znver4" }
            }
        }))
        .expect("tools/call aion_query_idioms returns response");
        assert_eq!(idioms_resp["result"]["isError"], false);
        let idioms_text = idioms_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("idioms text content");
        let idioms_json: Value = serde_json::from_str(idioms_text).expect("valid idioms json");
        let idioms_arr = idioms_json.as_array().expect("idioms array");
        assert_eq!(idioms_arr.len(), 1);
        assert_eq!(idioms_arr[0]["id"], "vec.dot_f32_avx512");

        let schema_resp = handle_jsonrpc_message(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "aion_schema", "arguments": {} }
        }))
        .expect("tools/call aion_schema returns response");
        assert_eq!(schema_resp["result"]["isError"], false);

        let unknown_resp = handle_jsonrpc_message(&json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "nonexistent/method"
        }))
        .expect("unknown method returns error");
        assert_eq!(unknown_resp["error"]["code"], -32601);
    }

    #[test]
    fn jsonrpc_tools_call_decode_b2_roundtrip_and_rejects_invalid() {
        let nodes = parse_aion_module(SAMPLE_MODULE).expect("sample parses");
        for (idx, node) in nodes.iter().enumerate() {
            let b2 = encode_b2_obj(node);
            let resp = handle_jsonrpc_message(&json!({
                "jsonrpc": "2.0",
                "id": 100 + idx,
                "method": "tools/call",
                "params": {
                    "name": "aion_decode_b2",
                    "arguments": { "node": b2 }
                }
            }))
            .expect("tools/call aion_decode_b2 returns response");
            assert_eq!(resp["result"]["isError"], false, "node {} failed", node.id());
            let decoded_text = resp["result"]["content"][0]["text"]
                .as_str()
                .expect("text content");
            assert_eq!(decoded_text, format_aion_node(node));
        }

        let mut invalid = encode_b2_obj(&nodes[0]);
        invalid.as_object_mut().unwrap().remove("k");
        let err_resp = handle_jsonrpc_message(&json!({
            "jsonrpc": "2.0",
            "id": 200,
            "method": "tools/call",
            "params": {
                "name": "aion_decode_b2",
                "arguments": { "node": invalid }
            }
        }))
        .expect("invalid decode returns response");
        assert_eq!(err_resp["result"]["isError"], true);
    }

    #[test]
    fn mcp_routes_module_via_roofline() {
        let compute_src = "\
@epoch(1)
@intent(\"Apply 3-stage Horner polynomial in place\")
@provenance(human,1,aion.init)
@effects(mem.arg_mut)
@fp(strict)
fn math.poly3_f32(dst:SliceMut<f32>,n:u32,scale:f32,bias:f32)->out:u32{
  for i:u32 in u32(0)..n{
    let x:f32=dst[i]:f32;
    let y:f32=alu::fma<f32>(x,scale,bias)[rounding=rn];
    let z:f32=alu::fma<f32>(y,scale,bias)[rounding=rn];
    let w:f32=alu::fma<f32>(z,scale,bias)[rounding=rn];
    set dst[i]=w;
  }
  return n;
}
";
        // Defaults: working_set_bytes=1048576, residency="host", gpu_saturated=false.
        let gpu_resp = handle_jsonrpc_message(&json!({
            "jsonrpc": "2.0",
            "id": 301,
            "method": "tools/call",
            "params": {
                "name": "aion_route_module",
                "arguments": { "source": compute_src }
            }
        }))
        .expect("tools/call aion_route_module returns response");
        assert_eq!(gpu_resp["result"]["isError"], false);
        let gpu_text = gpu_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("text content");
        let gpu_json: Value = serde_json::from_str(gpu_text).expect("valid route json");
        assert_eq!(gpu_json["ok"], true);
        let gpu_decisions = gpu_json["decisions"].as_array().expect("decisions array");
        assert_eq!(gpu_decisions.len(), 1);
        assert_eq!(gpu_decisions[0]["node_id"], "math.poly3_f32");
        assert_eq!(gpu_decisions[0]["working_set_bytes"], 1_048_576);
        assert_eq!(gpu_decisions[0]["residency"], "Host");
        assert_eq!(gpu_decisions[0]["gpu_saturated"], false);
        assert_eq!(gpu_decisions[0]["recommended"], "CudaSm120");

        let sat_resp = handle_jsonrpc_message(&json!({
            "jsonrpc": "2.0",
            "id": 302,
            "method": "tools/call",
            "params": {
                "name": "aion_route_module",
                "arguments": {
                    "source": compute_src,
                    "working_set_bytes": 1_048_576,
                    "residency": "host",
                    "gpu_saturated": true
                }
            }
        }))
        .expect("tools/call aion_route_module saturated returns response");
        assert_eq!(sat_resp["result"]["isError"], false);
        let sat_text = sat_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("text content");
        let sat_json: Value = serde_json::from_str(sat_text).expect("valid route json");
        assert_eq!(sat_json["ok"], true);
        let sat_decisions = sat_json["decisions"].as_array().expect("decisions array");
        assert_eq!(sat_decisions.len(), 1);
        assert_eq!(sat_decisions[0]["gpu_saturated"], true);
        assert_eq!(sat_decisions[0]["recommended"], "CpuAvx512");

        let bad_resp = handle_jsonrpc_message(&json!({
            "jsonrpc": "2.0",
            "id": 303,
            "method": "tools/call",
            "params": {
                "name": "aion_route_module",
                "arguments": {
                    "source": compute_src,
                    "residency": "invalid"
                }
            }
        }))
        .expect("invalid residency returns error response");
        assert_eq!(bad_resp["result"]["isError"], true);
    }
}
