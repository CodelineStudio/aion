// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//! `aion` CLI & MCP server entry point (`v0.2` Wave 3).

#![recursion_limit = "256"]

mod idioms;
mod mcp;

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use aion_codegen_cpu::{CodegenOptions, CodegenTier};
use aion_ir::{
    AionDiagnostic, TopNode, compute_node_hashes, decode_b2_obj, encode_b2_obj, format_aion_module,
    load_mix_manifest, parse_aion_module, verify_effect_lattice,
};
use aion_verify::{VerificationTier, VerifyConfig, verify_module};

const DEFAULT_GEN_DIR: &str = "/opt/aion-build/gen";
const DEFAULT_GPU_DIR: &str = "/opt/aion-build/gpu";
const DEFAULT_MIX_OUT_DIR: &str = "/opt/aion-build/mix_out";
const DEFAULT_MIX_CACHE_DIR: &str = "/opt/aion-build/mix_cache";
const DEFAULT_MIX_WORK_DIR: &str = "/opt/aion-build/mix_work";

enum CliError {
    Message(String),
    Silent,
}

impl From<String> for CliError {
    fn from(msg: String) -> Self {
        Self::Message(msg)
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(CliError::Message(msg)) => {
            eprintln!("{msg}");
            ExitCode::FAILURE
        }
        Err(CliError::Silent) => ExitCode::FAILURE,
    }
}

fn run() -> Result<(), CliError> {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        print_usage();
        return Err(CliError::Message("missing subcommand".to_owned()));
    };

    match cmd {
        "--version" | "-V" => {
            println!("aion 0.2.0");
            Ok(())
        }
        "--help" | "-h" => {
            print_usage();
            Ok(())
        }
        "fmt" => {
            let file = require_arg(&args, 1, "usage: aion fmt <file.aion>")?;
            let nodes = load_module(file)?;
            print!("{}", format_aion_module(&nodes));
            Ok(())
        }
        "hash" => {
            let file = require_arg(&args, 1, "usage: aion hash <file.aion>")?;
            let nodes = load_module(file)?;
            let mut entries = Vec::with_capacity(nodes.len());
            for node in &nodes {
                let h = compute_node_hashes(node);
                entries.push(serde_json::json!({
                    "id": node.id(),
                    "contract_hash": h.contract_hash,
                    "oracle_hash": h.oracle_hash,
                    "body_hash": h.body_hash,
                    "policy_hash": h.policy_hash,
                }));
            }
            let json = serde_json::to_string_pretty(&entries)
                .map_err(|e| format!("failed to serialize hashes: {e}"))?;
            println!("{json}");
            Ok(())
        }
        "b2" => {
            let file = require_arg(&args, 1, "usage: aion b2 <file.aion>")?;
            let nodes = load_module(file)?;
            for node in &nodes {
                let obj = encode_b2_obj(node);
                let line = serde_json::to_string(&obj)
                    .map_err(|e| format!("failed to serialize B2-obj: {e}"))?;
                println!("{line}");
            }
            Ok(())
        }
        "validate-b2" => {
            let file = require_arg(&args, 1, "usage: aion validate-b2 <file.jsonl>")?;
            let src =
                fs::read_to_string(file).map_err(|e| format!("failed to read {file}: {e}"))?;
            let mut count = 0usize;
            for (idx, line) in src.lines().enumerate() {
                if line.trim().is_empty() {
                    continue;
                }
                let val: serde_json::Value = serde_json::from_str(line).map_err(|e| {
                    AionDiagnostic {
                        error_code: "B2_INVALID_JSON".to_string(),
                        node_id: format!("line:{}", idx + 1),
                        violated_clause_idx: -1,
                        minimal_counterexample_inputs: serde_json::json!({ "line": idx + 1 }),
                        suggested_ast_repair_op: e.to_string(),
                    }
                    .to_json_capped()
                })?;
                mcp::validate_b2_obj(&val).map_err(|e| {
                    AionDiagnostic {
                        error_code: "B2_SCHEMA_INVALID".to_string(),
                        node_id: format!("line:{}", idx + 1),
                        violated_clause_idx: -1,
                        minimal_counterexample_inputs: serde_json::json!({ "line": idx + 1 }),
                        suggested_ast_repair_op: e,
                    }
                    .to_json_capped()
                })?;
                count += 1;
            }
            println!("{{\"ok\":true,\"validated_nodes\":{count}}}");
            Ok(())
        }
        "decode-b2" => {
            let file = require_arg(&args, 1, "usage: aion decode-b2 <file.jsonl>")?;
            let src =
                fs::read_to_string(file).map_err(|e| format!("failed to read {file}: {e}"))?;
            let mut nodes = Vec::new();
            for (idx, line) in src.lines().enumerate() {
                if line.trim().is_empty() {
                    continue;
                }
                let val: serde_json::Value = serde_json::from_str(line).map_err(|e| {
                    AionDiagnostic {
                        error_code: "B2_INVALID_JSON".to_string(),
                        node_id: format!("line:{}", idx + 1),
                        violated_clause_idx: -1,
                        minimal_counterexample_inputs: serde_json::json!({ "line": idx + 1 }),
                        suggested_ast_repair_op: e.to_string(),
                    }
                    .to_json_capped()
                })?;
                mcp::validate_b2_obj(&val).map_err(|e| {
                    AionDiagnostic {
                        error_code: "B2_SCHEMA_INVALID".to_string(),
                        node_id: format!("line:{}", idx + 1),
                        violated_clause_idx: -1,
                        minimal_counterexample_inputs: serde_json::json!({ "line": idx + 1 }),
                        suggested_ast_repair_op: e,
                    }
                    .to_json_capped()
                })?;
                let node = decode_b2_obj(&val)
                    .map_err(|diag| format!("line {}: {}", idx + 1, diag.to_json_capped()))?;
                nodes.push(node);
            }
            print!("{}", format_aion_module(&nodes));
            Ok(())
        }
        "spirv-check" => {
            let file = require_arg(&args, 1, "usage: aion spirv-check <file.aion>")?;
            let nodes = load_module(file)?;
            let summary =
                aion_codegen_accel::validate_slang_spirv(&nodes, file, Path::new(DEFAULT_GPU_DIR))?;
            println!("{summary}");
            Ok(())
        }
        "probe" => {
            let profile = aion_runtime::probe_silicon();
            let json = serde_json::to_string_pretty(&profile)
                .map_err(|e| format!("failed to serialize silicon profile: {e}"))?;
            println!("{json}");
            Ok(())
        }
        "build-capsule" => {
            let file = require_arg(
                &args,
                1,
                "usage: aion build-capsule <file.aion> [--out-dir=/opt/aion-build/capsule]",
            )?;
            let mut out_dir = PathBuf::from("/opt/aion-build/capsule");
            for arg in &args[2..] {
                if let Some(val) = arg.strip_prefix("--out-dir=") {
                    out_dir = PathBuf::from(val);
                } else {
                    return Err(CliError::Message(format!("unexpected flag '{arg}'")));
                }
            }
            let nodes = load_module(file)?;
            let opts = CodegenOptions {
                opt_level: "O3".to_owned(),
                default_tier: CodegenTier::Tier2FuzzSanitized,
                ..CodegenOptions::default()
            };
            let manifest = aion_codegen_cpu::build_isa_dylibs(
                &nodes,
                file,
                &out_dir,
                &PathBuf::from("/opt/aion-build/capsule_work"),
                &opts,
            )?;
            let json = serde_json::to_string_pretty(&manifest)
                .map_err(|e| format!("failed to serialize manifest: {e}"))?;
            println!("{json}");
            Ok(())
        }
        "schema" => {
            let mut llg = false;
            for arg in &args[1..] {
                if arg == "--llg" {
                    llg = true;
                } else {
                    return Err(CliError::Message(format!(
                        "unexpected flag '{arg}' (usage: aion schema [--llg])"
                    )));
                }
            }
            let schema = if llg {
                mcp::b2_obj_llg_schema()
            } else {
                mcp::b2_obj_json_schema()
            };
            let json = serde_json::to_string_pretty(&schema)
                .map_err(|e| format!("failed to serialize B2-obj schema: {e}"))?;
            println!("{json}");
            Ok(())
        }
        "idioms" => {
            let iopts = parse_idioms_args(&args[1..])?;
            let entries = idioms::query_idioms(iopts.query, iopts.silicon, iopts.store);
            let json = serde_json::to_string_pretty(&entries)
                .map_err(|e| format!("failed to serialize idioms: {e}"))?;
            println!("{json}");
            Ok(())
        }
        "mcp" => {
            mcp::run_stdio_mcp_server()?;
            Ok(())
        }
        "view" => {
            let file = require_arg(
                &args,
                1,
                "usage: aion view <file.aion> --lang=cpp23|rust|cuda|slang [--tier=1|2]",
            )?;
            let (lang, tier) = parse_view_flags(&args[2..])?;
            if tier == CodegenTier::Tier1SmtProved {
                eprintln!(
                    "warning: --tier=1 preview bypasses proof verification; use `aion build --verify` for sound Tier-1 emission"
                );
            }
            let nodes = load_module(file)?;
            let opts = CodegenOptions {
                default_tier: tier,
                ..CodegenOptions::default()
            };
            let rendered = match lang {
                "cpp23" => aion_codegen_cpu::emit_cpp23_with_options(&nodes, file, &opts),
                "rust" => aion_codegen_cpu::emit_rust(&nodes, file, &opts),
                "cuda" => aion_codegen_accel::emit_cuda(&nodes, file),
                "slang" => aion_codegen_accel::emit_slang(&nodes, file),
                other => {
                    return Err(CliError::Message(format!(
                        "unsupported view language: {other} (expected cpp23, rust, cuda, or slang)"
                    )));
                }
            }
            .map_err(|diag| diag.to_json_capped())?;
            print!("{rendered}");
            Ok(())
        }
        "gpu-check" => {
            let (file, mem_cap_mb) = parse_gpu_check_args(&args[1..])?;
            let nodes = load_module(file)?;
            let report = aion_codegen_accel::run_cuda_sm120_check(
                &nodes,
                file,
                Path::new(DEFAULT_GPU_DIR),
                mem_cap_mb,
            )?;
            let json = serde_json::to_string_pretty(&report)
                .map_err(|e| format!("failed to serialize GPU check report: {e}"))?;
            println!("{json}");
            if report.ok {
                Ok(())
            } else {
                Err(CliError::Silent)
            }
        }
        "verify" => {
            let opts = parse_verify_args(&args[1..])?;
            let nodes = load_module(opts.file)?;
            let report = verify_module(&nodes, &opts.cfg);
            if opts.json {
                let json = serde_json::to_string_pretty(&report)
                    .map_err(|e| format!("failed to serialize verification report: {e}"))?;
                println!("{json}");
            } else {
                for r in &report.receipts {
                    let self_tag = tier_label(r.self_tier);
                    let ceil_tag = tier_label(r.tier_ceil);
                    println!(
                        "{}: self={self_tag} ceil={ceil_tag} backend={} elapsed_ms={} notes={}",
                        r.node_id, r.backend, r.elapsed_ms, r.notes
                    );
                }
                for d in &report.diagnostics {
                    eprintln!("{}", d.to_json_capped());
                }
                println!(
                    "verify: {} ({} nodes, {} diagnostics)",
                    if report.passed { "PASS" } else { "FAIL" },
                    report.receipts.len(),
                    report.diagnostics.len()
                );
            }
            if report.passed {
                Ok(())
            } else {
                Err(CliError::Silent)
            }
        }
        "build" => {
            let bopts = parse_build_args(&args[1..])?;
            let nodes = load_module(bopts.file)?;
            let built = build_nodes(&nodes, bopts)?;
            println!("{}", built.display());
            Ok(())
        }
        "build-mix" => {
            let mopts = parse_build_mix_args(&args[1..])?;
            let (mix_manifest, nodes) = load_mix_manifest(Path::new(mopts.file))
                .map_err(|diag| diag.to_json_capped())?;
            if mopts.lib {
                let out_dir = mopts
                    .out_dir
                    .unwrap_or_else(|| PathBuf::from(DEFAULT_MIX_OUT_DIR));
                let json = build_mix_lib(
                    &mix_manifest.name,
                    &nodes,
                    mopts.file,
                    &out_dir,
                    mopts.verify,
                    mopts.opt_level,
                    mopts.march,
                    mopts.esbmc_timeout_ms,
                )?;
                println!("{json}");
            } else {
                let out_exe = mopts.out_exe.ok_or_else(|| {
                    CliError::Message(
                        "usage: aion build-mix <file.aim> (-o <exe> | --lib [--out-dir=<dir>]) [--verify] [--opt=O2|O3] [--march=<cpu>] [--esbmc-timeout-ms=N]".to_owned(),
                    )
                })?;
                let bopts = BuildCliArgs {
                    file: mopts.file,
                    out_exe,
                    verify: mopts.verify,
                    opt_level: mopts.opt_level,
                    march: mopts.march,
                    esbmc_timeout_ms: mopts.esbmc_timeout_ms,
                };
                let built = build_nodes(&nodes, bopts)?;
                println!("{}", built.display());
            }
            Ok(())
        }
        "import-header" => {
            let iopts = parse_import_header_args(&args[1..])?;
            let nodes = aion_codegen_cpu::import_c_header(
                Path::new(iopts.header),
                iopts.lib_id,
                iopts.semver,
            )
            .map_err(|diag| diag.to_json_capped())?;
            print!("{}", format_aion_module(&nodes));
            Ok(())
        }
        other => {
            print_usage();
            Err(CliError::Message(format!("unknown subcommand: {other}")))
        }
    }
}

struct VerifyCliArgs<'a> {
    file: &'a str,
    cfg: VerifyConfig,
    json: bool,
}

struct BuildCliArgs<'a> {
    file: &'a str,
    out_exe: PathBuf,
    verify: bool,
    opt_level: String,
    march: Option<String>,
    esbmc_timeout_ms: Option<u64>,
}

struct BuildMixCliArgs<'a> {
    file: &'a str,
    out_exe: Option<PathBuf>,
    lib: bool,
    out_dir: Option<PathBuf>,
    verify: bool,
    opt_level: String,
    march: Option<String>,
    esbmc_timeout_ms: Option<u64>,
}

struct ImportHeaderCliArgs<'a> {
    header: &'a str,
    lib_id: &'a str,
    semver: &'a str,
}

struct IdiomsCliArgs<'a> {
    query: &'a str,
    silicon: Option<&'a str>,
    store: Option<&'a Path>,
}

fn prepare_codegen_options(
    nodes: &[TopNode],
    opt_level: String,
    march: Option<String>,
    verify: bool,
    esbmc_timeout_ms: Option<u64>,
) -> Result<CodegenOptions, CliError> {
    verify_effect_lattice(nodes).map_err(|diag| diag.to_json_capped())?;

    let mut cg_opts = CodegenOptions {
        opt_level,
        march,
        default_tier: CodegenTier::Tier2FuzzSanitized,
        node_tiers: BTreeMap::new(),
        bounds_proved_nodes: BTreeSet::new(),
    };

    if verify {
        let mut vcfg = VerifyConfig::default();
        if let Some(ms) = esbmc_timeout_ms {
            vcfg.esbmc_timeout_ms = ms;
        }
        let report = verify_module(nodes, &vcfg);
        if !report.passed {
            for d in &report.diagnostics {
                eprintln!("{}", d.to_json_capped());
            }
            return Err(CliError::Message(format!(
                "verification failed ({} diagnostics); aborting build",
                report.diagnostics.len()
            )));
        }
        for r in &report.receipts {
            let cg_tier = match r.tier_ceil {
                VerificationTier::Tier1SmtProved => CodegenTier::Tier1SmtProved,
                VerificationTier::Tier2FuzzSanitized => CodegenTier::Tier2FuzzSanitized,
            };
            cg_opts.node_tiers.insert(r.node_id.clone(), cg_tier);
            if r.bounds_proved {
                cg_opts.bounds_proved_nodes.insert(r.node_id.clone());
            }
        }
    }

    Ok(cg_opts)
}

fn build_nodes(nodes: &[TopNode], bopts: BuildCliArgs<'_>) -> Result<PathBuf, CliError> {
    let cg_opts = prepare_codegen_options(
        nodes,
        bopts.opt_level,
        bopts.march,
        bopts.verify,
        bopts.esbmc_timeout_ms,
    )?;

    aion_codegen_cpu::build_native_executable_with_options(
        nodes,
        bopts.file,
        &bopts.out_exe,
        Path::new(DEFAULT_GEN_DIR),
        &cg_opts,
    )
    .map_err(CliError::Message)
}

fn compute_mix_lib_hash(
    nodes: &[TopNode],
    verify: bool,
    opt_level: &str,
    march: Option<&str>,
    out_dir: &Path,
) -> String {
    let mut rows: Vec<(String, String, String, String)> = nodes
        .iter()
        .map(|node| {
            let h = compute_node_hashes(node);
            (
                node.id().to_owned(),
                h.contract_hash,
                h.body_hash,
                h.policy_hash,
            )
        })
        .collect();
    rows.sort();
    let mut hasher = blake3::Hasher::new();
    for (id, contract_hash, body_hash, policy_hash) in rows {
        hasher.update(id.as_bytes());
        hasher.update(b"\0");
        hasher.update(contract_hash.as_bytes());
        hasher.update(b"\0");
        hasher.update(body_hash.as_bytes());
        hasher.update(b"\0");
        hasher.update(policy_hash.as_bytes());
        hasher.update(b"\n");
    }
    hasher.update(b"lib-v2\0");
    hasher.update(if verify { b"verify=1\0" } else { b"verify=0\0" });
    hasher.update(opt_level.as_bytes());
    hasher.update(b"\0");
    hasher.update(march.unwrap_or("").as_bytes());
    hasher.update(b"\0");
    hasher.update(out_dir.to_string_lossy().as_bytes());
    hasher.finalize().to_hex().to_string()
}

fn sanitize_mix_cache_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for ch in name.chars() {
        match ch {
            'a'..='z' | 'A'..='Z' | '0'..='9' | '_' | '-' | '.' => out.push(ch),
            _ => out.push('_'),
        }
    }
    let trimmed = out.trim_matches('.');
    if trimmed.is_empty() {
        "mix".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn write_mix_hash_atomic(path: &Path, digest: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    }
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("mix.hash");
    let tmp_path = path.with_file_name(format!(".{file_name}.{}.tmp", std::process::id()));
    fs::write(&tmp_path, digest)
        .map_err(|e| format!("failed to write temp hash {}: {e}", tmp_path.display()))?;
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "failed to rename hash {} -> {}: {e}",
            tmp_path.display(),
            path.display()
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn build_mix_lib(
    mix_name: &str,
    nodes: &[TopNode],
    source_file: &str,
    out_dir: &Path,
    verify: bool,
    opt_level: String,
    march: Option<String>,
    esbmc_timeout_ms: Option<u64>,
) -> Result<String, CliError> {
    let digest = compute_mix_lib_hash(nodes, verify, &opt_level, march.as_deref(), out_dir);
    let cache_name = sanitize_mix_cache_name(mix_name);
    let dir_tag = &blake3::hash(out_dir.to_string_lossy().as_bytes()).to_hex()[..12];
    let hash_path = Path::new(DEFAULT_MIX_CACHE_DIR).join(format!("{cache_name}.{dir_tag}.hash"));
    let manifest_path = out_dir.join("capsule_manifest.json");

    if manifest_path.is_file() {
        if let Ok(cached_hash) = fs::read_to_string(&hash_path) {
            if cached_hash.trim() == digest {
                if let Ok(raw_manifest) = fs::read_to_string(&manifest_path) {
                    if let Ok(mut val) = serde_json::from_str::<serde_json::Value>(&raw_manifest) {
                        let all_exist = val
                            .get("targets")
                            .and_then(|t| t.as_array())
                            .is_some_and(|arr| {
                                !arr.is_empty()
                                    && arr.iter().all(|item| {
                                        item.get("so_path")
                                            .and_then(|p| p.as_str())
                                            .is_some_and(|p| Path::new(p).is_file())
                                    })
                            });
                        if all_exist {
                            if let Some(obj) = val.as_object_mut() {
                                obj.insert("cache_hit".to_owned(), serde_json::Value::Bool(true));
                            }
                            return serde_json::to_string_pretty(&val).map_err(|e| {
                                CliError::Message(format!(
                                    "failed to serialize cached manifest: {e}"
                                ))
                            });
                        }
                    }
                }
            }
        }
    }

    let cg_opts = prepare_codegen_options(nodes, opt_level, march, verify, esbmc_timeout_ms)?;
    let manifest = aion_codegen_cpu::build_isa_dylibs(
        nodes,
        source_file,
        out_dir,
        Path::new(DEFAULT_MIX_WORK_DIR),
        &cg_opts,
    )
    .map_err(CliError::Message)?;
    write_mix_hash_atomic(&hash_path, &digest).map_err(CliError::Message)?;

    let mut val = serde_json::to_value(&manifest)
        .map_err(|e| CliError::Message(format!("failed to serialize manifest: {e}")))?;
    if let Some(obj) = val.as_object_mut() {
        obj.insert("cache_hit".to_owned(), serde_json::Value::Bool(false));
    }
    serde_json::to_string_pretty(&val)
        .map_err(|e| CliError::Message(format!("failed to serialize manifest: {e}")))
}

fn require_arg<'a>(args: &'a [String], idx: usize, usage: &str) -> Result<&'a str, String> {
    args.get(idx)
        .map(String::as_str)
        .ok_or_else(|| usage.to_owned())
}

fn parse_view_flags(rest: &[String]) -> Result<(&str, CodegenTier), String> {
    let usage = "usage: aion view <file.aion> --lang=cpp23|rust|cuda|slang [--tier=1|2]";
    let mut lang: Option<&str> = None;
    let mut tier = CodegenTier::Tier2FuzzSanitized;
    let mut i = 0;
    while i < rest.len() {
        let arg = rest[i].as_str();
        if let Some(val) = arg.strip_prefix("--lang=") {
            lang = Some(val);
            i += 1;
        } else if arg == "--lang" {
            let val = rest.get(i + 1).ok_or_else(|| usage.to_owned())?;
            lang = Some(val.as_str());
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--tier=") {
            tier = parse_tier(val)?;
            i += 1;
        } else if arg == "--tier" {
            let val = rest.get(i + 1).ok_or_else(|| usage.to_owned())?;
            tier = parse_tier(val)?;
            i += 2;
        } else {
            return Err(format!("unexpected argument '{arg}' ({usage})"));
        }
    }
    let lang = lang.ok_or_else(|| format!("missing --lang=cpp23|rust|cuda|slang ({usage})"))?;
    Ok((lang, tier))
}

fn parse_gpu_check_args(rest: &[String]) -> Result<(&str, u32), String> {
    let usage = "usage: aion gpu-check <file.aion> [--mem-cap-mb=1536]";
    let mut file: Option<&str> = None;
    let mut mem_cap_mb = aion_codegen_accel::CUDA_TEST_MEM_CAP_MB;
    let mut i = 0;
    while i < rest.len() {
        let arg = rest[i].as_str();
        if let Some(val) = arg.strip_prefix("--mem-cap-mb=") {
            mem_cap_mb = parse_u64_flag("--mem-cap-mb", val)?
                .try_into()
                .map_err(|_| "--mem-cap-mb exceeds u32::MAX".to_owned())?;
            i += 1;
        } else if arg == "--mem-cap-mb" {
            let val = rest.get(i + 1).ok_or_else(|| usage.to_owned())?;
            mem_cap_mb = parse_u64_flag("--mem-cap-mb", val)?
                .try_into()
                .map_err(|_| "--mem-cap-mb exceeds u32::MAX".to_owned())?;
            i += 2;
        } else if arg.starts_with('-') {
            return Err(format!("unexpected flag '{arg}' ({usage})"));
        } else if file.is_none() {
            file = Some(arg);
            i += 1;
        } else {
            return Err(format!("unexpected positional argument '{arg}' ({usage})"));
        }
    }
    if mem_cap_mb == 0 {
        return Err("--mem-cap-mb must be > 0".to_owned());
    }
    let file = file.ok_or_else(|| usage.to_owned())?;
    Ok((file, mem_cap_mb))
}

fn parse_tier(val: &str) -> Result<CodegenTier, String> {
    match val {
        "1" => Ok(CodegenTier::Tier1SmtProved),
        "2" => Ok(CodegenTier::Tier2FuzzSanitized),
        other => Err(format!("invalid --tier value '{other}' (expected 1 or 2)")),
    }
}

fn parse_verify_args(rest: &[String]) -> Result<VerifyCliArgs<'_>, String> {
    let usage = "usage: aion verify <file.aion> [--esbmc-timeout-ms=N] [--no-fuzz] [--no-esbmc] [--no-shadow] [--json]";
    let mut file: Option<&str> = None;
    let mut cfg = VerifyConfig::default();
    let mut json = false;
    let mut i = 0;
    while i < rest.len() {
        let arg = rest[i].as_str();
        if let Some(val) = arg.strip_prefix("--esbmc-timeout-ms=") {
            cfg.esbmc_timeout_ms = parse_u64_flag("--esbmc-timeout-ms", val)?;
            i += 1;
        } else if arg == "--esbmc-timeout-ms" {
            let val = rest.get(i + 1).ok_or_else(|| usage.to_owned())?;
            cfg.esbmc_timeout_ms = parse_u64_flag("--esbmc-timeout-ms", val)?;
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--fuzz-runs=") {
            cfg.fuzz_runs = parse_u64_flag("--fuzz-runs", val)?
                .try_into()
                .map_err(|_| "--fuzz-runs exceeds u32::MAX".to_owned())?;
            i += 1;
        } else if let Some(val) = arg.strip_prefix("--cache-dir=") {
            cfg.cache_dir = Some(PathBuf::from(val));
            i += 1;
        } else if arg == "--no-cache" {
            cfg.cache_dir = None;
            i += 1;
        } else if arg == "--no-fuzz" {
            cfg.run_fuzz_fallback = false;
            i += 1;
        } else if arg == "--no-esbmc" {
            cfg.run_esbmc = false;
            i += 1;
        } else if arg == "--no-shadow" {
            cfg.run_shadow_rustc = false;
            i += 1;
        } else if arg == "--json" {
            json = true;
            i += 1;
        } else if arg.starts_with('-') {
            return Err(format!("unexpected flag '{arg}' ({usage})"));
        } else if file.is_none() {
            file = Some(arg);
            i += 1;
        } else {
            return Err(format!("unexpected positional argument '{arg}' ({usage})"));
        }
    }
    let file = file.ok_or_else(|| usage.to_owned())?;
    Ok(VerifyCliArgs { file, cfg, json })
}

fn parse_build_args(rest: &[String]) -> Result<BuildCliArgs<'_>, String> {
    let usage = "usage: aion build <file.aion> -o <exe> [--verify] [--opt=O2|O3] [--march=<cpu>] [--esbmc-timeout-ms=N]";
    let mut file: Option<&str> = None;
    let mut out_exe: Option<PathBuf> = None;
    let mut verify = false;
    let mut opt_level = "O2".to_owned();
    let mut march: Option<String> = None;
    let mut esbmc_timeout_ms: Option<u64> = None;
    let mut i = 0;
    while i < rest.len() {
        let arg = rest[i].as_str();
        if arg == "-o" {
            let val = rest.get(i + 1).ok_or_else(|| usage.to_owned())?;
            out_exe = Some(PathBuf::from(val));
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--out=") {
            out_exe = Some(PathBuf::from(val));
            i += 1;
        } else if arg == "--verify" {
            verify = true;
            i += 1;
        } else if let Some(val) = arg.strip_prefix("--opt=") {
            if val != "O2" && val != "O3" {
                return Err(format!("invalid --opt value '{val}' (expected O2 or O3)"));
            }
            opt_level = val.to_owned();
            i += 1;
        } else if let Some(val) = arg.strip_prefix("--march=") {
            if val.is_empty() {
                return Err("--march value must not be empty".to_owned());
            }
            march = Some(val.to_owned());
            i += 1;
        } else if let Some(val) = arg.strip_prefix("--esbmc-timeout-ms=") {
            esbmc_timeout_ms = Some(parse_u64_flag("--esbmc-timeout-ms", val)?);
            i += 1;
        } else if arg == "--esbmc-timeout-ms" {
            let val = rest.get(i + 1).ok_or_else(|| usage.to_owned())?;
            esbmc_timeout_ms = Some(parse_u64_flag("--esbmc-timeout-ms", val)?);
            i += 2;
        } else if arg.starts_with('-') {
            return Err(format!("unexpected flag '{arg}' ({usage})"));
        } else if file.is_none() {
            file = Some(arg);
            i += 1;
        } else {
            return Err(format!("unexpected positional argument '{arg}' ({usage})"));
        }
    }

    let file = file.ok_or_else(|| usage.to_owned())?;
    let out_exe = out_exe.ok_or_else(|| usage.to_owned())?;
    Ok(BuildCliArgs {
        file,
        out_exe,
        verify,
        opt_level,
        march,
        esbmc_timeout_ms,
    })
}

fn parse_build_mix_args(rest: &[String]) -> Result<BuildMixCliArgs<'_>, String> {
    let usage = "usage: aion build-mix <file.aim> (-o <exe> | --lib [--out-dir=<dir>]) [--verify] [--opt=O2|O3] [--march=<cpu>] [--esbmc-timeout-ms=N]";
    let mut file: Option<&str> = None;
    let mut out_exe: Option<PathBuf> = None;
    let mut lib = false;
    let mut out_dir: Option<PathBuf> = None;
    let mut verify = false;
    let mut opt_level = "O2".to_owned();
    let mut march: Option<String> = None;
    let mut esbmc_timeout_ms: Option<u64> = None;
    let mut i = 0;
    while i < rest.len() {
        let arg = rest[i].as_str();
        if arg == "-o" {
            let val = rest.get(i + 1).ok_or_else(|| usage.to_owned())?;
            out_exe = Some(PathBuf::from(val));
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--out=") {
            out_exe = Some(PathBuf::from(val));
            i += 1;
        } else if arg == "--lib" {
            lib = true;
            i += 1;
        } else if let Some(val) = arg.strip_prefix("--out-dir=") {
            if val.is_empty() {
                return Err("--out-dir value must not be empty".to_owned());
            }
            out_dir = Some(PathBuf::from(val));
            i += 1;
        } else if arg == "--out-dir" {
            let val = rest.get(i + 1).ok_or_else(|| usage.to_owned())?;
            if val.is_empty() {
                return Err("--out-dir value must not be empty".to_owned());
            }
            out_dir = Some(PathBuf::from(val));
            i += 2;
        } else if arg == "--verify" {
            verify = true;
            i += 1;
        } else if let Some(val) = arg.strip_prefix("--opt=") {
            if val != "O2" && val != "O3" {
                return Err(format!("invalid --opt value '{val}' (expected O2 or O3)"));
            }
            opt_level = val.to_owned();
            i += 1;
        } else if let Some(val) = arg.strip_prefix("--march=") {
            if val.is_empty() {
                return Err("--march value must not be empty".to_owned());
            }
            march = Some(val.to_owned());
            i += 1;
        } else if let Some(val) = arg.strip_prefix("--esbmc-timeout-ms=") {
            esbmc_timeout_ms = Some(parse_u64_flag("--esbmc-timeout-ms", val)?);
            i += 1;
        } else if arg == "--esbmc-timeout-ms" {
            let val = rest.get(i + 1).ok_or_else(|| usage.to_owned())?;
            esbmc_timeout_ms = Some(parse_u64_flag("--esbmc-timeout-ms", val)?);
            i += 2;
        } else if arg.starts_with('-') {
            return Err(format!("unexpected flag '{arg}' ({usage})"));
        } else if file.is_none() {
            file = Some(arg);
            i += 1;
        } else {
            return Err(format!("unexpected positional argument '{arg}' ({usage})"));
        }
    }

    let file = file.ok_or_else(|| usage.to_owned())?;
    if lib {
        if out_exe.is_some() {
            return Err("--lib cannot be combined with -o/--out".to_owned());
        }
    } else if out_dir.is_some() {
        return Err("--out-dir requires --lib".to_owned());
    } else if out_exe.is_none() {
        return Err(usage.to_owned());
    }

    Ok(BuildMixCliArgs {
        file,
        out_exe,
        lib,
        out_dir,
        verify,
        opt_level,
        march,
        esbmc_timeout_ms,
    })
}

fn parse_import_header_args(rest: &[String]) -> Result<ImportHeaderCliArgs<'_>, String> {
    let usage = "usage: aion import-header <foo.h> --lib=<id> --semver=<range>";
    let mut header: Option<&str> = None;
    let mut lib_id: Option<&str> = None;
    let mut semver: Option<&str> = None;
    let mut i = 0;
    while i < rest.len() {
        let arg = rest[i].as_str();
        if let Some(val) = arg.strip_prefix("--lib=") {
            if val.is_empty() {
                return Err("--lib value must not be empty".to_owned());
            }
            lib_id = Some(val);
            i += 1;
        } else if arg == "--lib" {
            let val = rest.get(i + 1).ok_or_else(|| usage.to_owned())?;
            if val.is_empty() {
                return Err("--lib value must not be empty".to_owned());
            }
            lib_id = Some(val.as_str());
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--semver=") {
            if val.is_empty() {
                return Err("--semver value must not be empty".to_owned());
            }
            semver = Some(val);
            i += 1;
        } else if arg == "--semver" {
            let val = rest.get(i + 1).ok_or_else(|| usage.to_owned())?;
            if val.is_empty() {
                return Err("--semver value must not be empty".to_owned());
            }
            semver = Some(val.as_str());
            i += 2;
        } else if arg.starts_with('-') {
            return Err(format!("unexpected flag '{arg}' ({usage})"));
        } else if header.is_none() {
            header = Some(arg);
            i += 1;
        } else {
            return Err(format!("unexpected positional argument '{arg}' ({usage})"));
        }
    }
    let header = header.ok_or_else(|| usage.to_owned())?;
    let lib_id = lib_id.ok_or_else(|| format!("missing --lib=<id> ({usage})"))?;
    let semver = semver.ok_or_else(|| format!("missing --semver=<range> ({usage})"))?;
    Ok(ImportHeaderCliArgs {
        header,
        lib_id,
        semver,
    })
}

fn parse_idioms_args(rest: &[String]) -> Result<IdiomsCliArgs<'_>, String> {
    let usage = "usage: aion idioms [--query=<q>] [--silicon=<s>] [--store=<path.jsonl>]";
    let mut query = "";
    let mut silicon: Option<&str> = None;
    let mut store: Option<&Path> = None;
    let mut i = 0;
    while i < rest.len() {
        let arg = rest[i].as_str();
        if let Some(val) = arg.strip_prefix("--query=") {
            query = val;
            i += 1;
        } else if arg == "--query" {
            let val = rest.get(i + 1).ok_or_else(|| usage.to_owned())?;
            query = val.as_str();
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--silicon=") {
            silicon = Some(val);
            i += 1;
        } else if arg == "--silicon" {
            let val = rest.get(i + 1).ok_or_else(|| usage.to_owned())?;
            silicon = Some(val.as_str());
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--store=") {
            if val.is_empty() {
                return Err("--store value must not be empty".to_owned());
            }
            store = Some(Path::new(val));
            i += 1;
        } else if arg == "--store" {
            let val = rest.get(i + 1).ok_or_else(|| usage.to_owned())?;
            if val.is_empty() {
                return Err("--store value must not be empty".to_owned());
            }
            store = Some(Path::new(val.as_str()));
            i += 2;
        } else {
            return Err(format!("unexpected argument '{arg}' ({usage})"));
        }
    }
    Ok(IdiomsCliArgs {
        query,
        silicon,
        store,
    })
}

fn parse_u64_flag(flag: &str, val: &str) -> Result<u64, String> {
    val.parse::<u64>()
        .map_err(|_| format!("invalid integer for {flag}: '{val}'"))
}

fn tier_label(tier: VerificationTier) -> &'static str {
    match tier {
        VerificationTier::Tier1SmtProved => "tier1",
        VerificationTier::Tier2FuzzSanitized => "tier2",
    }
}

fn load_module(path: &str) -> Result<Vec<TopNode>, String> {
    let src = fs::read_to_string(path).map_err(|e| format!("failed to read {path}: {e}"))?;
    parse_aion_module(&src).map_err(|diag| diag.to_json_capped())
}

fn print_usage() {
    eprintln!("aion 0.2.0");
    eprintln!("usage:");
    eprintln!("  aion fmt <file.aion>");
    eprintln!("  aion hash <file.aion>");
    eprintln!("  aion b2 <file.aion>");
    eprintln!("  aion validate-b2 <file.jsonl>");
    eprintln!("  aion decode-b2 <file.jsonl>");
    eprintln!("  aion schema [--llg]");
    eprintln!("  aion idioms [--query=<q>] [--silicon=<s>] [--store=<path.jsonl>]");
    eprintln!("  aion mcp");
    eprintln!("  aion probe");
    eprintln!("  aion build-capsule <file.aion> [--out-dir=/opt/aion-build/capsule]");
    eprintln!("  aion spirv-check <file.aion>");
    eprintln!("  aion view <file.aion> --lang=cpp23|rust|cuda|slang [--tier=1|2]");
    eprintln!("  aion gpu-check <file.aion> [--mem-cap-mb=1536]");
    eprintln!("  aion verify <file.aion> [--esbmc-timeout-ms=N] [--no-fuzz] [--no-esbmc] [--no-shadow] [--json]");
    eprintln!("  aion build <file.aion> -o <exe> [--verify] [--opt=O2|O3] [--march=<cpu>] [--esbmc-timeout-ms=N]");
    eprintln!("  aion build-mix <file.aim> (-o <exe> | --lib [--out-dir=<dir>]) [--verify] [--opt=O2|O3] [--march=<cpu>] [--esbmc-timeout-ms=N]");
    eprintln!("  aion import-header <foo.h> --lib=<id> --semver=<range>");
}
