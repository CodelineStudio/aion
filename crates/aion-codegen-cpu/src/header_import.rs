// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//! `libclang` / Clang AST JSON C header importer emitting `AionAbiV1` `ExternCppNode` stubs.

use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

use aion_ir::{AionDiagnostic, ExternCppNode, LANG_EPOCH, Param, Provenance, TopNode, Type};
use serde_json::Value;

use crate::codegen_diag;

const DEFAULT_IMPORT_EFFECT: &str = "ffi.external";
const ALLOWED_IMPORT_EFFECTS: &[&str] = &[
    "arena.alloc",
    "clock.read",
    "device.dispatch",
    "ffi.external",
    "io.fs",
    "io.net",
    "mem.arg_mut",
    "pure",
    "state.ephemeral",
];

fn normalize_import_effects(
    node_id: &str,
    effects: &[String],
) -> Result<Vec<String>, AionDiagnostic> {
    if effects.is_empty() {
        return Ok(vec![DEFAULT_IMPORT_EFFECT.to_owned()]);
    }
    let mut normalized = Vec::with_capacity(effects.len());
    for eff in effects {
        let trimmed = eff.trim();
        if trimmed.is_empty() || !ALLOWED_IMPORT_EFFECTS.contains(&trimmed) {
            return Err(codegen_diag(
                "INVALID_IMPORT_EFFECT",
                node_id,
                "use_closed_lattice_effect",
            ));
        }
        normalized.push(trimmed.to_owned());
    }
    normalized.sort();
    normalized.dedup();
    if normalized.iter().any(|e| e == "pure") {
        return Err(codegen_diag(
            "INVALID_IMPORT_EFFECT",
            node_id,
            "remove_pure_from_effects",
        ));
    }
    if !normalized.iter().any(|e| e == DEFAULT_IMPORT_EFFECT) {
        normalized.push(DEFAULT_IMPORT_EFFECT.to_owned());
        normalized.sort();
    }
    Ok(normalized)
}

/// Invoke `clang -Xclang -ast-dump=json -fsyntax-only` on `header_path` and import matching
/// C function declarations into `ExternCppNode` stubs with the provided validated `effects`.
/// Passing an empty `effects` slice defaults to `["ffi.external"]`.
pub fn import_c_header_with_effects(
    header_path: &Path,
    lib_id: &str,
    semver: &str,
    effects: &[String],
) -> Result<Vec<TopNode>, AionDiagnostic> {
    let node_id = header_path.display().to_string();
    let normalized_effects = normalize_import_effects(&node_id, effects)?;
    let output = Command::new("clang")
        .arg("-Xclang")
        .arg("-ast-dump=json")
        .arg("-fsyntax-only")
        .arg(header_path)
        .output()
        .map_err(|_| {
            codegen_diag(
                "CLANG_INVOKE_FAILED",
                &node_id,
                "ensure_clang_is_installed_on_path",
            )
        })?;

    if !output.status.success() {
        return Err(codegen_diag(
            "CLANG_AST_DUMP_FAILED",
            &node_id,
            "fix_c_header_syntax_errors",
        ));
    }

    let json_text = String::from_utf8(output.stdout).map_err(|_| {
        codegen_diag(
            "CLANG_AST_INVALID_UTF8",
            &node_id,
            "ensure_utf8_header_and_clang_output",
        )
    })?;

    let header_filter = header_path.to_string_lossy();
    parse_clang_ast_json_with_effects(
        &json_text,
        &header_filter,
        lib_id,
        semver,
        &normalized_effects,
    )
}

/// Invoke `clang -Xclang -ast-dump=json -fsyntax-only` on `header_path` and import matching
/// C function declarations into `ExternCppNode` stubs defaulting to `["ffi.external"]`.
pub fn import_c_header(
    header_path: &Path,
    lib_id: &str,
    semver: &str,
) -> Result<Vec<TopNode>, AionDiagnostic> {
    import_c_header_with_effects(header_path, lib_id, semver, &[])
}

/// Parse Clang `-Xclang -ast-dump=json -fsyntax-only` output and emit `ExternCppNode` stubs for
/// non-variadic, supported-type `FunctionDecl` entries matching `header_filter` with validated
/// `effects` (defaulting to `["ffi.external"]` when empty).
pub fn parse_clang_ast_json_with_effects(
    json_text: &str,
    header_filter: &str,
    lib_id: &str,
    semver: &str,
    effects: &[String],
) -> Result<Vec<TopNode>, AionDiagnostic> {
    let normalized_effects = normalize_import_effects(lib_id, effects)?;
    let root: Value = serde_json::from_str(json_text).map_err(|_| {
        codegen_diag(
            "INVALID_CLANG_AST_JSON",
            lib_id,
            "provide_valid_clang_ast_dump_json",
        )
    })?;

    let mut nodes = Vec::new();
    let mut seen_symbols = BTreeSet::new();
    let mut current_file: Option<String> = None;

    if let Some(inner) = root.get("inner").and_then(Value::as_array) {
        collect_decls(
            inner,
            header_filter,
            lib_id,
            semver,
            &normalized_effects,
            &mut current_file,
            &mut seen_symbols,
            &mut nodes,
        );
    }

    Ok(nodes)
}

/// Parse Clang `-Xclang -ast-dump=json -fsyntax-only` output and emit `ExternCppNode` stubs for
/// non-variadic, supported-type `FunctionDecl` entries matching `header_filter`.
pub fn parse_clang_ast_json(
    json_text: &str,
    header_filter: &str,
    lib_id: &str,
    semver: &str,
) -> Result<Vec<TopNode>, AionDiagnostic> {
    parse_clang_ast_json_with_effects(json_text, header_filter, lib_id, semver, &[])
}

#[allow(clippy::too_many_arguments)]
fn collect_decls(
    decls: &[Value],
    header_filter: &str,
    lib_id: &str,
    semver: &str,
    effects: &[String],
    current_file: &mut Option<String>,
    seen_symbols: &mut BTreeSet<String>,
    out: &mut Vec<TopNode>,
) {
    for decl in decls {
        if let Some(file) = extract_loc_file(decl) {
            *current_file = Some(file.to_owned());
        }

        let Some(kind) = decl.get("kind").and_then(Value::as_str) else {
            continue;
        };

        if kind == "LinkageSpecDecl" {
            if let Some(inner) = decl.get("inner").and_then(Value::as_array) {
                collect_decls(
                    inner,
                    header_filter,
                    lib_id,
                    semver,
                    effects,
                    current_file,
                    seen_symbols,
                    out,
                );
            }
            continue;
        }

        if kind != "FunctionDecl" {
            continue;
        }

        let Some(active_file) = current_file.as_deref() else {
            continue;
        };
        if !file_matches_filter(active_file, header_filter) {
            continue;
        }

        if let Some(node) = import_function_decl(decl, lib_id, semver, effects, seen_symbols) {
            out.push(TopNode::ExternCpp(node));
        }
    }
}

fn extract_loc_file(decl: &Value) -> Option<&str> {
    let loc = decl.get("loc")?;
    loc.get("file")
        .and_then(Value::as_str)
        .or_else(|| {
            loc.get("expansionLoc")
                .and_then(|s| s.get("file"))
                .and_then(Value::as_str)
        })
        .or_else(|| {
            loc.get("spellingLoc")
                .and_then(|s| s.get("file"))
                .and_then(Value::as_str)
        })
}

fn file_matches_filter(file: &str, header_filter: &str) -> bool {
    if header_filter.is_empty() {
        return false;
    }
    let file_norm = file.replace('\\', "/");
    let filter_norm = header_filter.replace('\\', "/");
    if file_norm == filter_norm {
        return true;
    }
    if let Some(prefix) = file_norm.strip_suffix(&filter_norm) {
        if prefix.is_empty() || prefix.ends_with('/') {
            return true;
        }
    }
    if let Some(filter_base) = filter_norm.rsplit('/').next() {
        if !filter_norm.contains('/') {
            return file_norm.rsplit('/').next() == Some(filter_base);
        }
        if !file_norm.contains('/') || file_norm.starts_with("./") {
            return file_norm.rsplit('/').next() == Some(filter_base);
        }
    }
    false
}

fn import_function_decl(
    decl: &Value,
    lib_id: &str,
    semver: &str,
    effects: &[String],
    seen_symbols: &mut BTreeSet<String>,
) -> Option<ExternCppNode> {
    if decl
        .get("isImplicit")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return None;
    }
    if decl.get("storageClass").and_then(Value::as_str) == Some("static") {
        return None;
    }

    let symbol = decl.get("name").and_then(Value::as_str)?;
    if symbol.is_empty() || seen_symbols.contains(symbol) {
        return None;
    }

    let type_obj = decl.get("type")?;
    let type_qual = type_obj.get("qualType").and_then(Value::as_str)?;
    let type_desugared = type_obj.get("desugaredQualType").and_then(Value::as_str);

    let is_variadic = decl
        .get("variadic")
        .and_then(Value::as_bool)
        .unwrap_or(false)
        || type_qual.contains("...")
        || type_desugared.is_some_and(|d| d.contains("..."));
    if is_variadic {
        return None;
    }

    let ret_ty = extract_return_type_str(type_qual)
        .and_then(|r| map_c_type(r, true))
        .or_else(|| {
            type_desugared
                .and_then(extract_return_type_str)
                .and_then(|r| map_c_type(r, true))
        })?;

    let mut inputs = Vec::new();
    if let Some(inner) = decl.get("inner").and_then(Value::as_array) {
        let mut arg_idx = 0usize;
        for child in inner {
            if child.get("kind").and_then(Value::as_str) != Some("ParmVarDecl") {
                continue;
            }
            let param_ty_obj = child.get("type")?;
            let param_ty = map_c_type_from_value(param_ty_obj, false)?;
            let raw_name = child.get("name").and_then(Value::as_str).unwrap_or("");
            let param_name = sanitize_ident_segment(raw_name, &format!("arg{arg_idx}"));
            arg_idx += 1;
            inputs.push(Param {
                name: param_name,
                ty: param_ty,
            });
        }
    }

    seen_symbols.insert(symbol.to_owned());

    let id_prefix = sanitize_ident_segment(lib_id, "ffi");
    let id_sym = sanitize_ident_segment(symbol, "fn");

    Some(ExternCppNode {
        lang_epoch: LANG_EPOCH,
        id: format!("{id_prefix}.{id_sym}"),
        intent: format!("Imported C function {symbol} from {lib_id}"),
        provenance: Provenance {
            author: "importer".to_owned(),
            epoch: LANG_EPOCH,
            tool: "aion.header_import".to_owned(),
        },
        effects: effects.to_vec(),
        abi: "AionAbiV1".to_owned(),
        lib_id: lib_id.to_owned(),
        semver: semver.to_owned(),
        symbol: symbol.to_owned(),
        trampoline: "noexcept_catch_status".to_owned(),
        mxcsr_guard: true,
        vzeroupper: true,
        inputs,
        output: Param {
            name: "out".to_owned(),
            ty: ret_ty,
        },
    })
}

fn extract_return_type_str(qual: &str) -> Option<&str> {
    let trimmed = qual.trim();
    if !trimmed.ends_with(')') {
        return None;
    }
    let mut depth = 0usize;
    let mut open_idx = None;
    for (idx, ch) in trimmed.char_indices().rev() {
        match ch {
            ')' => depth += 1,
            '(' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    open_idx = Some(idx);
                    break;
                }
            }
            _ => {}
        }
    }
    let idx = open_idx?;
    let ret = trimmed[..idx].trim();
    if ret.is_empty() { None } else { Some(ret) }
}

fn map_c_type_from_value(ty_obj: &Value, allow_void: bool) -> Option<Type> {
    if let Some(qual) = ty_obj.get("qualType").and_then(Value::as_str) {
        if let Some(mapped) = map_c_type(qual, allow_void) {
            return Some(mapped);
        }
    }
    if let Some(desugared) = ty_obj.get("desugaredQualType").and_then(Value::as_str) {
        return map_c_type(desugared, allow_void);
    }
    None
}

fn map_c_type(raw: &str, allow_void: bool) -> Option<Type> {
    let normalized = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    if normalized.is_empty() {
        return None;
    }

    if let Some(star_pos) = normalized.rfind('*') {
        let after = normalized[star_pos + 1..].trim();
        for tok in after.split_whitespace() {
            if !matches!(tok, "const" | "restrict" | "__restrict" | "__restrict__") {
                return None;
            }
        }
        let before = normalized[..star_pos].trim();
        if before.contains('*') || before.contains('[') || before.contains('(') {
            return None;
        }
        let mut is_const = false;
        let mut pointee_tokens = Vec::new();
        for tok in before.split_whitespace() {
            match tok {
                "const" => is_const = true,
                "restrict" | "__restrict" | "__restrict__" => {}
                "volatile" => return None,
                other => pointee_tokens.push(other),
            }
        }
        let pointee = pointee_tokens.join(" ");
        // Idiomatic C byte buffers: `const char *` -> `Slice<u8>`, `char *` -> `SliceMut<u8>`,
        // and for parameters (`!allow_void`), `const void *` -> `Slice<u8>`, `void *` -> `SliceMut<u8>`.
        // Keep `void *` / `const void *` return types skipped for safety.
        let elem = if pointee == "char" || (pointee == "void" && !allow_void) {
            Type::U8
        } else {
            map_c_scalar_type(&pointee)?
        };
        return if is_const {
            Some(Type::Slice {
                elem: Box::new(elem),
            })
        } else {
            Some(Type::SliceMut {
                elem: Box::new(elem),
            })
        };
    }

    if normalized.contains('[') || normalized.contains('(') {
        return None;
    }
    let mut base_tokens = Vec::new();
    for tok in normalized.split_whitespace() {
        match tok {
            "const" | "restrict" | "__restrict" | "__restrict__" => {}
            "volatile" => return None,
            other => base_tokens.push(other),
        }
    }
    let base = base_tokens.join(" ");
    if base == "void" {
        return if allow_void { Some(Type::Unit) } else { None };
    }
    map_c_scalar_type(&base)
}

fn map_c_scalar_type(base: &str) -> Option<Type> {
    match base {
        "bool" | "_Bool" => Some(Type::Bool),
        "int8_t" | "char" | "signed char" => Some(Type::I8),
        "uint8_t" | "unsigned char" => Some(Type::U8),
        "int16_t" | "short" | "short int" | "signed short" | "signed short int" => Some(Type::I16),
        "uint16_t" | "unsigned short" | "unsigned short int" => Some(Type::U16),
        "int32_t" | "int" | "signed" | "signed int" => Some(Type::I32),
        "uint32_t" | "unsigned int" | "unsigned" => Some(Type::U32),
        "int64_t" | "long" | "long int" | "signed long" | "signed long int" | "long long"
        | "long long int" | "signed long long" | "signed long long int" | "ptrdiff_t"
        | "ssize_t" => Some(Type::I64),
        "uint64_t" | "unsigned long" | "unsigned long int" | "unsigned long long"
        | "unsigned long long int" | "size_t" => Some(Type::U64),
        "float" => Some(Type::F32),
        "double" => Some(Type::F64),
        _ => None,
    }
}

fn sanitize_ident_segment(raw: &str, fallback: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        return fallback.to_owned();
    }
    if out.as_bytes()[0].is_ascii_digit() {
        out.insert(0, '_');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_CLANG_AST_JSON: &str = r#"{
  "id": "0x1",
  "kind": "TranslationUnitDecl",
  "inner": [
    {
      "id": "0x2",
      "kind": "FunctionDecl",
      "loc": { "file": "/usr/include/math.h", "line": 12, "col": 8 },
      "name": "sin",
      "type": { "qualType": "double (double)" },
      "inner": [
        { "kind": "ParmVarDecl", "name": "x", "type": { "qualType": "double" } }
      ]
    },
    {
      "id": "0x3",
      "kind": "FunctionDecl",
      "loc": { "line": 15, "col": 8 },
      "name": "cos",
      "type": { "qualType": "double (double)" },
      "inner": [
        { "kind": "ParmVarDecl", "name": "x", "type": { "qualType": "double" } }
      ]
    },
    {
      "id": "0x4",
      "kind": "FunctionDecl",
      "loc": { "file": "/opt/sdk/dsp_api.h", "line": 4, "col": 5 },
      "name": "dsp_scale",
      "type": { "qualType": "int32_t (const float *, float *, uint32_t, float)" },
      "inner": [
        { "kind": "ParmVarDecl", "name": "src", "type": { "qualType": "const float *" } },
        { "kind": "ParmVarDecl", "name": "dst", "type": { "qualType": "float *" } },
        { "kind": "ParmVarDecl", "name": "len", "type": { "qualType": "uint32_t", "desugaredQualType": "unsigned int" } },
        { "kind": "ParmVarDecl", "name": "gain", "type": { "qualType": "float" } }
      ]
    },
    {
      "id": "0x5",
      "kind": "FunctionDecl",
      "loc": { "line": 6, "col": 6 },
      "name": "dsp_reset",
      "type": { "qualType": "void (void)" }
    },
    {
      "id": "0x6",
      "kind": "FunctionDecl",
      "loc": { "line": 8, "col": 5 },
      "name": "dsp_log",
      "type": { "qualType": "int (const char *, ...)" },
      "variadic": true,
      "inner": [
        { "kind": "ParmVarDecl", "name": "fmt", "type": { "qualType": "const char *" } }
      ]
    },
    {
      "id": "0x7",
      "kind": "FunctionDecl",
      "loc": { "line": 10, "col": 5 },
      "name": "dsp_take_ctx",
      "type": { "qualType": "int (struct DspCtx *)" },
      "inner": [
        { "kind": "ParmVarDecl", "name": "ctx", "type": { "qualType": "struct DspCtx *" } }
      ]
    },
    {
      "id": "0x8",
      "kind": "FunctionDecl",
      "loc": { "line": 12, "col": 6 },
      "name": "dsp_enabled",
      "type": { "qualType": "_Bool (int64_t, unsigned long long, signed char, unsigned char, short, unsigned short)" },
      "inner": [
        { "kind": "ParmVarDecl", "name": "a", "type": { "qualType": "int64_t" } },
        { "kind": "ParmVarDecl", "name": "b", "type": { "qualType": "unsigned long long" } },
        { "kind": "ParmVarDecl", "name": "c", "type": { "qualType": "signed char" } },
        { "kind": "ParmVarDecl", "name": "d", "type": { "qualType": "unsigned char" } },
        { "kind": "ParmVarDecl", "name": "e", "type": { "qualType": "short" } },
        { "kind": "ParmVarDecl", "name": "f", "type": { "qualType": "unsigned short" } }
      ]
    }
  ]
}"#;

    #[test]
    fn parses_clang_ast_json_with_inheritance_pointers_and_skips() {
        let nodes = parse_clang_ast_json(SAMPLE_CLANG_AST_JSON, "dsp_api.h", "dsp", "^1.0.0")
            .expect("AST JSON parses");
        assert_eq!(nodes.len(), 3);

        let TopNode::ExternCpp(scale) = &nodes[0] else {
            panic!("expected ExternCpp node");
        };
        assert_eq!(scale.id, "dsp.dsp_scale");
        assert_eq!(scale.symbol, "dsp_scale");
        assert_eq!(scale.abi, "AionAbiV1");
        assert_eq!(scale.lib_id, "dsp");
        assert_eq!(scale.semver, "^1.0.0");
        assert_eq!(scale.effects, vec!["ffi.external".to_owned()]);
        assert_eq!(scale.trampoline, "noexcept_catch_status");
        assert!(scale.mxcsr_guard);
        assert!(scale.vzeroupper);
        assert_eq!(scale.provenance.author, "importer");
        assert_eq!(scale.output.ty, Type::I32);
        assert_eq!(scale.inputs.len(), 4);
        assert_eq!(
            scale.inputs[0].ty,
            Type::Slice {
                elem: Box::new(Type::F32),
            }
        );
        assert_eq!(
            scale.inputs[1].ty,
            Type::SliceMut {
                elem: Box::new(Type::F32),
            }
        );
        assert_eq!(scale.inputs[2].ty, Type::U32);
        assert_eq!(scale.inputs[3].ty, Type::F32);

        let TopNode::ExternCpp(reset) = &nodes[1] else {
            panic!("expected ExternCpp node");
        };
        assert_eq!(reset.symbol, "dsp_reset");
        assert!(reset.inputs.is_empty());
        assert_eq!(reset.output.ty, Type::Unit);

        let TopNode::ExternCpp(enabled) = &nodes[2] else {
            panic!("expected ExternCpp node");
        };
        assert_eq!(enabled.symbol, "dsp_enabled");
        assert_eq!(enabled.output.ty, Type::Bool);
        assert_eq!(
            enabled
                .inputs
                .iter()
                .map(|p| p.ty.clone())
                .collect::<Vec<_>>(),
            vec![
                Type::I64,
                Type::U64,
                Type::I8,
                Type::U8,
                Type::I16,
                Type::U16,
            ]
        );
    }

    #[test]
    fn rejects_invalid_json_and_filters_suffix_boundary() {
        let err = parse_clang_ast_json("{not json", "dsp_api.h", "dsp", "^1.0.0").unwrap_err();
        assert_eq!(err.error_code, "INVALID_CLANG_AST_JSON");

        // Must not match "my_dsp_api.h" when filtering for "dsp_api.h".
        let json = r#"{
  "kind": "TranslationUnitDecl",
  "inner": [
    {
      "kind": "FunctionDecl",
      "loc": { "file": "/opt/sdk/my_dsp_api.h", "line": 1 },
      "name": "wrong_hdr",
      "type": { "qualType": "int (void)" }
    }
  ]
}"#;
        let nodes = parse_clang_ast_json(json, "dsp_api.h", "dsp", "^1.0.0").unwrap();
        assert!(nodes.is_empty());
    }

    #[test]
    fn imports_lz4_style_char_buffers_and_size_types() {
        let json = r#"{
  "kind": "TranslationUnitDecl",
  "inner": [
    {
      "kind": "FunctionDecl",
      "loc": { "file": "/usr/include/lz4.h", "line": 10 },
      "name": "LZ4_versionNumber",
      "type": { "qualType": "int (void)" }
    },
    {
      "kind": "FunctionDecl",
      "loc": { "line": 20 },
      "name": "LZ4_compressBound",
      "type": { "qualType": "int (int)" },
      "inner": [
        { "kind": "ParmVarDecl", "name": "inputSize", "type": { "qualType": "int" } }
      ]
    },
    {
      "kind": "FunctionDecl",
      "loc": { "line": 30 },
      "name": "LZ4_decompress_safe",
      "type": { "qualType": "int (const char * restrict, char * __restrict, int, int)" },
      "inner": [
        { "kind": "ParmVarDecl", "name": "src", "type": { "qualType": "const char * restrict" } },
        { "kind": "ParmVarDecl", "name": "dst", "type": { "qualType": "char * __restrict" } },
        { "kind": "ParmVarDecl", "name": "compressedSize", "type": { "qualType": "int" } },
        { "kind": "ParmVarDecl", "name": "dstCapacity", "type": { "qualType": "int" } }
      ]
    },
    {
      "kind": "FunctionDecl",
      "loc": { "line": 40 },
      "name": "buf_metrics",
      "type": { "qualType": "size_t (char, size_t, ptrdiff_t, ssize_t, const char * const)" },
      "inner": [
        { "kind": "ParmVarDecl", "name": "ch", "type": { "qualType": "char" } },
        { "kind": "ParmVarDecl", "name": "n", "type": { "qualType": "const size_t" } },
        { "kind": "ParmVarDecl", "name": "diff", "type": { "qualType": "ptrdiff_t" } },
        { "kind": "ParmVarDecl", "name": "sdiff", "type": { "qualType": "ssize_t" } },
        { "kind": "ParmVarDecl", "name": "raw", "type": { "qualType": "const char * const" } }
      ]
    }
  ]
}"#;
        let nodes = parse_clang_ast_json(json, "lz4.h", "lz4", "^1.9.0")
            .expect("LZ4 AST JSON parses");
        assert_eq!(nodes.len(), 4);

        let TopNode::ExternCpp(ver) = &nodes[0] else {
            panic!("expected ExternCpp node");
        };
        assert_eq!(ver.id, "lz4.LZ4_versionNumber");
        assert_eq!(ver.symbol, "LZ4_versionNumber");
        assert!(ver.inputs.is_empty());
        assert_eq!(ver.output.ty, Type::I32);

        let TopNode::ExternCpp(bound) = &nodes[1] else {
            panic!("expected ExternCpp node");
        };
        assert_eq!(bound.id, "lz4.LZ4_compressBound");
        assert_eq!(bound.symbol, "LZ4_compressBound");
        assert_eq!(bound.inputs.len(), 1);
        assert_eq!(bound.inputs[0].ty, Type::I32);
        assert_eq!(bound.output.ty, Type::I32);

        let TopNode::ExternCpp(decomp) = &nodes[2] else {
            panic!("expected ExternCpp node");
        };
        assert_eq!(decomp.id, "lz4.LZ4_decompress_safe");
        assert_eq!(decomp.symbol, "LZ4_decompress_safe");
        assert_eq!(decomp.output.ty, Type::I32);
        assert_eq!(
            decomp
                .inputs
                .iter()
                .map(|p| p.ty.clone())
                .collect::<Vec<_>>(),
            vec![
                Type::Slice {
                    elem: Box::new(Type::U8),
                },
                Type::SliceMut {
                    elem: Box::new(Type::U8),
                },
                Type::I32,
                Type::I32,
            ]
        );

        let TopNode::ExternCpp(metrics) = &nodes[3] else {
            panic!("expected ExternCpp node");
        };
        assert_eq!(metrics.output.ty, Type::U64);
        assert_eq!(
            metrics
                .inputs
                .iter()
                .map(|p| p.ty.clone())
                .collect::<Vec<_>>(),
            vec![
                Type::I8,
                Type::U64,
                Type::I64,
                Type::I64,
                Type::Slice {
                    elem: Box::new(Type::U8),
                },
            ]
        );
    }

    #[test]
    fn imports_zstd_style_void_buffer_params() {
        let json = r#"{
  "kind": "TranslationUnitDecl",
  "inner": [
    {
      "kind": "FunctionDecl",
      "loc": { "file": "/usr/include/zstd.h", "line": 155 },
      "name": "ZSTD_compress",
      "type": { "qualType": "size_t (void *, size_t, const void *, size_t, int)" },
      "inner": [
        { "kind": "ParmVarDecl", "name": "dst", "type": { "qualType": "void *" } },
        { "kind": "ParmVarDecl", "name": "dstCapacity", "type": { "qualType": "size_t" } },
        { "kind": "ParmVarDecl", "name": "src", "type": { "qualType": "const void *" } },
        { "kind": "ParmVarDecl", "name": "srcSize", "type": { "qualType": "size_t" } },
        { "kind": "ParmVarDecl", "name": "compressionLevel", "type": { "qualType": "int" } }
      ]
    },
    {
      "kind": "FunctionDecl",
      "loc": { "line": 165 },
      "name": "ZSTD_decompress",
      "type": { "qualType": "size_t (void *, size_t, const void *, size_t)" },
      "inner": [
        { "kind": "ParmVarDecl", "name": "dst", "type": { "qualType": "void *" } },
        { "kind": "ParmVarDecl", "name": "dstCapacity", "type": { "qualType": "size_t" } },
        { "kind": "ParmVarDecl", "name": "src", "type": { "qualType": "const void *" } },
        { "kind": "ParmVarDecl", "name": "compressedSize", "type": { "qualType": "size_t" } }
      ]
    },
    {
      "kind": "FunctionDecl",
      "loc": { "line": 175 },
      "name": "void_buf_restrict",
      "type": { "qualType": "size_t (void * restrict, const void * __restrict, const void * __restrict__)" },
      "inner": [
        { "kind": "ParmVarDecl", "name": "dst", "type": { "qualType": "void * restrict" } },
        { "kind": "ParmVarDecl", "name": "src_a", "type": { "qualType": "const void * __restrict" } },
        { "kind": "ParmVarDecl", "name": "src_b", "type": { "qualType": "const void * __restrict__" } }
      ]
    },
    {
      "kind": "FunctionDecl",
      "loc": { "line": 185 },
      "name": "alloc_raw",
      "type": { "qualType": "void *(size_t)" },
      "inner": [
        { "kind": "ParmVarDecl", "name": "n", "type": { "qualType": "size_t" } }
      ]
    },
    {
      "kind": "FunctionDecl",
      "loc": { "line": 190 },
      "name": "peek_raw",
      "type": { "qualType": "const void *(size_t)" },
      "inner": [
        { "kind": "ParmVarDecl", "name": "n", "type": { "qualType": "size_t" } }
      ]
    },
    {
      "kind": "FunctionDecl",
      "loc": { "line": 195 },
      "name": "take_out_ptr",
      "type": { "qualType": "int (void **)" },
      "inner": [
        { "kind": "ParmVarDecl", "name": "out", "type": { "qualType": "void **" } }
      ]
    }
  ]
}"#;
        let nodes = parse_clang_ast_json(json, "zstd.h", "zstd", "^1.5.0")
            .expect("zstd AST JSON parses");
        assert_eq!(nodes.len(), 3);

        let TopNode::ExternCpp(compress) = &nodes[0] else {
            panic!("expected ExternCpp node");
        };
        assert_eq!(compress.id, "zstd.ZSTD_compress");
        assert_eq!(compress.symbol, "ZSTD_compress");
        assert_eq!(compress.output.ty, Type::U64);
        assert_eq!(
            compress
                .inputs
                .iter()
                .map(|p| p.ty.clone())
                .collect::<Vec<_>>(),
            vec![
                Type::SliceMut {
                    elem: Box::new(Type::U8),
                },
                Type::U64,
                Type::Slice {
                    elem: Box::new(Type::U8),
                },
                Type::U64,
                Type::I32,
            ]
        );

        let TopNode::ExternCpp(decompress) = &nodes[1] else {
            panic!("expected ExternCpp node");
        };
        assert_eq!(decompress.id, "zstd.ZSTD_decompress");
        assert_eq!(decompress.symbol, "ZSTD_decompress");
        assert_eq!(decompress.output.ty, Type::U64);
        assert_eq!(
            decompress
                .inputs
                .iter()
                .map(|p| p.ty.clone())
                .collect::<Vec<_>>(),
            vec![
                Type::SliceMut {
                    elem: Box::new(Type::U8),
                },
                Type::U64,
                Type::Slice {
                    elem: Box::new(Type::U8),
                },
                Type::U64,
            ]
        );

        let TopNode::ExternCpp(restricted) = &nodes[2] else {
            panic!("expected ExternCpp node");
        };
        assert_eq!(restricted.symbol, "void_buf_restrict");
        assert_eq!(restricted.output.ty, Type::U64);
        assert_eq!(
            restricted
                .inputs
                .iter()
                .map(|p| p.ty.clone())
                .collect::<Vec<_>>(),
            vec![
                Type::SliceMut {
                    elem: Box::new(Type::U8),
                },
                Type::Slice {
                    elem: Box::new(Type::U8),
                },
                Type::Slice {
                    elem: Box::new(Type::U8),
                },
            ]
        );
    }

    #[test]
    fn custom_effects_propagate_and_validate() {
        let custom = vec!["io.fs".to_owned()];
        let nodes = parse_clang_ast_json_with_effects(
            SAMPLE_CLANG_AST_JSON,
            "dsp_api.h",
            "dsp",
            "^1.0.0",
            &custom,
        )
        .expect("custom effect parses");
        assert!(!nodes.is_empty());
        for node in &nodes {
            let TopNode::ExternCpp(ext) = node else {
                panic!("expected ExternCpp node");
            };
            assert_eq!(
                ext.effects,
                vec!["ffi.external".to_owned(), "io.fs".to_owned()]
            );
        }

        let multi = vec![
            "io.fs".to_owned(),
            "ffi.external".to_owned(),
            "io.fs".to_owned(),
        ];
        let deduped = parse_clang_ast_json_with_effects(
            SAMPLE_CLANG_AST_JSON,
            "dsp_api.h",
            "dsp",
            "^1.0.0",
            &multi,
        )
        .expect("multiple effects normalize");
        let TopNode::ExternCpp(first) = &deduped[0] else {
            panic!("expected ExternCpp node");
        };
        assert_eq!(
            first.effects,
            vec!["ffi.external".to_owned(), "io.fs".to_owned()]
        );

        let err_unknown = parse_clang_ast_json_with_effects(
            SAMPLE_CLANG_AST_JSON,
            "dsp_api.h",
            "dsp",
            "^1.0.0",
            &["bogus.cap".to_owned()],
        )
        .unwrap_err();
        assert_eq!(err_unknown.error_code, "INVALID_IMPORT_EFFECT");

        let err_empty = parse_clang_ast_json_with_effects(
            SAMPLE_CLANG_AST_JSON,
            "dsp_api.h",
            "dsp",
            "^1.0.0",
            &["".to_owned()],
        )
        .unwrap_err();
        assert_eq!(err_empty.error_code, "INVALID_IMPORT_EFFECT");

        let err_pure_mix = parse_clang_ast_json_with_effects(
            SAMPLE_CLANG_AST_JSON,
            "dsp_api.h",
            "dsp",
            "^1.0.0",
            &["pure".to_owned(), "io.fs".to_owned()],
        )
        .unwrap_err();
        assert_eq!(err_pure_mix.error_code, "INVALID_IMPORT_EFFECT");

        let err_cli = import_c_header_with_effects(
            Path::new("/nonexistent.h"),
            "dsp",
            "^1.0.0",
            &["invalid.effect".to_owned()],
        )
        .unwrap_err();
        assert_eq!(err_cli.error_code, "INVALID_IMPORT_EFFECT");
    }
}
