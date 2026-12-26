// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//! `aion` CLI & MCP server entry point (`v0.2` Wave 3).

#![recursion_limit = "256"]

mod idioms;
mod mcp;

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::Instant;

use aion_codegen_cpu::{CodegenOptions, CodegenTier};
use aion_ir::{
    AionDiagnostic, TopNode, Type, compute_node_hashes, decode_b2_obj, encode_b2_obj,
    format_aion_module, load_mix_manifest, parse_aion_module, verify_effect_lattice,
};
use aion_verify::{VerificationTier, VerifyConfig, verify_module};

const DEFAULT_GEN_DIR: &str = "/opt/aion-build/gen";
const DEFAULT_RUN_DIR: &str = "/opt/aion-build/run";
const DEFAULT_GPU_DIR: &str = "/opt/aion-build/gpu";
const DEFAULT_MIX_OUT_DIR: &str = "/opt/aion-build/mix_out";
const DEFAULT_MIX_CACHE_DIR: &str = "/opt/aion-build/mix_cache";
const DEFAULT_MIX_WORK_DIR: &str = "/opt/aion-build/mix_work";
const DEFAULT_MINIMODELS_DIR: &str = "/opt/aion-build/minimodels";
const DEFAULT_IREE_PYTHON: &str = "/opt/aion-venv/bin/python";

enum CliError {
    Message(String),
    Silent,
    Code(u8),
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
        Err(CliError::Code(code)) => ExitCode::from(code),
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
        "route" => {
            let ropts = parse_route_args(&args[1..])?;
            let nodes = load_module(ropts.file)?;
            let decisions = aion_codegen_accel::route_module(
                &nodes,
                ropts.bytes,
                ropts.residency,
                ropts.gpu_saturated,
            );
            let json = serde_json::to_string_pretty(&decisions)
                .map_err(|e| format!("failed to serialize route decisions: {e}"))?;
            println!("{json}");
            Ok(())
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
            let nodes = aion_codegen_cpu::import_c_header_with_effects(
                Path::new(iopts.header),
                iopts.lib_id,
                iopts.semver,
                &iopts.effects,
            )
            .map_err(|diag| diag.to_json_capped())?;
            print!("{}", format_aion_module(&nodes));
            Ok(())
        }
        "upgrade" => {
            let uopts = parse_upgrade_args(&args[1..])?;
            let nodes = load_module(uopts.file)?;
            let (upgraded, receipts) =
                aion_ir::upgrade::auto_upgrade_module(&nodes, uopts.to_epoch)
                    .map_err(|e| CliError::Message(e.to_owned()))?;
            let formatted = format_aion_module(&upgraded);
            if uopts.receipt {
                let payload = serde_json::json!({
                    "receipts": receipts,
                    "module": formatted,
                });
                let json = serde_json::to_string_pretty(&payload)
                    .map_err(|e| format!("failed to serialize upgrade output: {e}"))?;
                println!("{json}");
            } else {
                print!("{formatted}");
            }
            Ok(())
        }
        "run" => {
            let ropts = parse_run_args(&args[1..])?;
            let nodes = load_module(ropts.file)?;
            run_module_cmd(&nodes, ropts)
        }
        "minimodel-compile" => {
            let mopts = parse_minimodel_compile_args(&args[1..])?;
            minimodel_compile_cmd(mopts)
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
    effects: Vec<String>,
}

struct UpgradeCliArgs<'a> {
    file: &'a str,
    to_epoch: u32,
    receipt: bool,
}

struct RunCliArgs<'a> {
    file: &'a str,
    trace: bool,
    route: bool,
    march: Option<&'a str>,
}

#[derive(Debug, PartialEq, Eq)]
struct MinimodelCompileCliArgs<'a> {
    input: &'a str,
    out_path: PathBuf,
    backend: &'a str,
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

#[derive(Debug, PartialEq, Eq)]
struct RouteCliArgs<'a> {
    file: &'a str,
    bytes: u64,
    residency: aion_codegen_accel::Residency,
    gpu_saturated: bool,
}

fn parse_residency(val: &str) -> Result<aion_codegen_accel::Residency, String> {
    match val {
        "host" => Ok(aion_codegen_accel::Residency::Host),
        "vram" => Ok(aion_codegen_accel::Residency::Vram),
        "cold" => Ok(aion_codegen_accel::Residency::Cold),
        other => Err(format!(
            "invalid --residency value '{other}' (expected host, vram, or cold)"
        )),
    }
}

fn parse_route_args(rest: &[String]) -> Result<RouteCliArgs<'_>, String> {
    let usage = "usage: aion route <file.aion> [--bytes=<N>] [--residency=host|vram|cold] [--gpu-saturated]";
    let mut file: Option<&str> = None;
    let mut bytes: u64 = 1_048_576;
    let mut residency = aion_codegen_accel::Residency::Host;
    let mut gpu_saturated = false;
    let mut i = 0;
    while i < rest.len() {
        let arg = rest[i].as_str();
        if let Some(val) = arg.strip_prefix("--bytes=") {
            bytes = parse_u64_flag("--bytes", val)?;
            i += 1;
        } else if arg == "--bytes" {
            let val = rest.get(i + 1).ok_or_else(|| usage.to_owned())?;
            bytes = parse_u64_flag("--bytes", val)?;
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--residency=") {
            residency = parse_residency(val)?;
            i += 1;
        } else if arg == "--residency" {
            let val = rest.get(i + 1).ok_or_else(|| usage.to_owned())?;
            residency = parse_residency(val)?;
            i += 2;
        } else if arg == "--gpu-saturated" {
            gpu_saturated = true;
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
    Ok(RouteCliArgs {
        file,
        bytes,
        residency,
        gpu_saturated,
    })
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
    let usage = "usage: aion import-header <foo.h> --lib=<id> --semver=<range> [--effect=<cap>]...";
    let mut header: Option<&str> = None;
    let mut lib_id: Option<&str> = None;
    let mut semver: Option<&str> = None;
    let mut effects: Vec<String> = Vec::new();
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
        } else if let Some(val) = arg.strip_prefix("--effect=") {
            if val.is_empty() {
                return Err("--effect value must not be empty".to_owned());
            }
            effects.push(val.to_owned());
            i += 1;
        } else if arg == "--effect" {
            let val = rest.get(i + 1).ok_or_else(|| usage.to_owned())?;
            if val.is_empty() {
                return Err("--effect value must not be empty".to_owned());
            }
            effects.push(val.clone());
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
        effects,
    })
}

fn parse_upgrade_args(rest: &[String]) -> Result<UpgradeCliArgs<'_>, String> {
    let usage = "usage: aion upgrade <file.aion> --to-epoch=<N> [--receipt]";
    let mut file: Option<&str> = None;
    let mut to_epoch: Option<u32> = None;
    let mut receipt = false;
    let mut i = 0;
    while i < rest.len() {
        let arg = rest[i].as_str();
        if let Some(val) = arg.strip_prefix("--to-epoch=") {
            let parsed = parse_u64_flag("--to-epoch", val)?;
            to_epoch = Some(
                parsed
                    .try_into()
                    .map_err(|_| "--to-epoch exceeds u32::MAX".to_owned())?,
            );
            i += 1;
        } else if arg == "--to-epoch" {
            let val = rest.get(i + 1).ok_or_else(|| usage.to_owned())?;
            let parsed = parse_u64_flag("--to-epoch", val)?;
            to_epoch = Some(
                parsed
                    .try_into()
                    .map_err(|_| "--to-epoch exceeds u32::MAX".to_owned())?,
            );
            i += 2;
        } else if arg == "--receipt" {
            receipt = true;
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
    let to_epoch = to_epoch.ok_or_else(|| format!("missing --to-epoch=<N> ({usage})"))?;
    Ok(UpgradeCliArgs {
        file,
        to_epoch,
        receipt,
    })
}

fn parse_run_args(rest: &[String]) -> Result<RunCliArgs<'_>, String> {
    let usage = "usage: aion run <file.aion> [--trace] [--route] [--march=<cpu>]";
    let mut file: Option<&str> = None;
    let mut trace = false;
    let mut route = false;
    let mut march: Option<&str> = None;
    let mut i = 0;
    while i < rest.len() {
        let arg = rest[i].as_str();
        if arg == "--trace" {
            trace = true;
            i += 1;
        } else if arg == "--route" {
            route = true;
            i += 1;
        } else if let Some(val) = arg.strip_prefix("--march=") {
            if val.is_empty() {
                return Err("--march value must not be empty".to_owned());
            }
            march = Some(val);
            i += 1;
        } else if arg == "--march" {
            let val = rest.get(i + 1).ok_or_else(|| usage.to_owned())?;
            if val.is_empty() {
                return Err("--march value must not be empty".to_owned());
            }
            march = Some(val.as_str());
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
    Ok(RunCliArgs {
        file,
        trace,
        route,
        march,
    })
}

fn parse_minimodel_compile_args(rest: &[String]) -> Result<MinimodelCompileCliArgs<'_>, String> {
    let usage =
        "usage: aion minimodel-compile <input.mlir> [--out=<model.vmfb>] [--backend=llvm-cpu]";
    let mut input: Option<&str> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut backend = "llvm-cpu";
    let mut i = 0;
    while i < rest.len() {
        let arg = rest[i].as_str();
        if let Some(val) = arg.strip_prefix("--out=") {
            if val.is_empty() {
                return Err("--out value must not be empty".to_owned());
            }
            out_path = Some(PathBuf::from(val));
            i += 1;
        } else if arg == "--out" {
            let val = rest.get(i + 1).ok_or_else(|| usage.to_owned())?;
            if val.is_empty() {
                return Err("--out value must not be empty".to_owned());
            }
            out_path = Some(PathBuf::from(val));
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--backend=") {
            if val.is_empty() {
                return Err("--backend value must not be empty".to_owned());
            }
            backend = val;
            i += 1;
        } else if arg == "--backend" {
            let val = rest.get(i + 1).ok_or_else(|| usage.to_owned())?;
            if val.is_empty() {
                return Err("--backend value must not be empty".to_owned());
            }
            backend = val.as_str();
            i += 2;
        } else if arg.starts_with('-') {
            return Err(format!("unexpected flag '{arg}' ({usage})"));
        } else if input.is_none() {
            if arg.is_empty() {
                return Err("input path must not be empty".to_owned());
            }
            input = Some(arg);
            i += 1;
        } else {
            return Err(format!("unexpected positional argument '{arg}' ({usage})"));
        }
    }
    let input = input.ok_or_else(|| usage.to_owned())?;
    let out_path = match out_path {
        Some(path) => path,
        None => {
            let stem = Path::new(input)
                .file_stem()
                .and_then(|s| s.to_str())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| format!("cannot derive output stem from input path '{input}'"))?;
            PathBuf::from(DEFAULT_MINIMODELS_DIR).join(format!("{stem}.vmfb"))
        }
    };
    Ok(MinimodelCompileCliArgs {
        input,
        out_path,
        backend,
    })
}

fn minimodel_compile_cmd(mopts: MinimodelCompileCliArgs<'_>) -> Result<(), CliError> {
    let input_path = Path::new(mopts.input);
    if !input_path.is_file() {
        return Err(CliError::Message(format!(
            "minimodel-compile: input file not found: {}",
            mopts.input
        )));
    }
    if let Some(parent) = mopts.out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
        }
    }

    let py_snippet = "import sys; import iree.compiler.tools as t; t.compile_file(sys.argv[1], output_file=sys.argv[2], target_backends=[sys.argv[3]])";
    let start = Instant::now();
    let output = Command::new(DEFAULT_IREE_PYTHON)
        .arg("-c")
        .arg(py_snippet)
        .arg(input_path)
        .arg(&mopts.out_path)
        .arg(mopts.backend)
        .output()
        .map_err(|e| format!("minimodel-compile: failed to invoke {DEFAULT_IREE_PYTHON}: {e}"))?;
    let compile_ms = (start.elapsed().as_secs_f64() * 1000.0 * 1000.0).round() / 1000.0;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let detail = if !stderr.trim().is_empty() {
            stderr.trim()
        } else {
            stdout.trim()
        };
        return Err(CliError::Message(format!(
            "minimodel-compile: IREE compilation failed ({}): {detail}",
            output.status
        )));
    }

    let bytes = fs::read(&mopts.out_path).map_err(|e| {
        format!(
            "minimodel-compile: failed to read output {}: {e}",
            mopts.out_path.display()
        )
    })?;
    let vmfb_bytes = bytes.len();
    let blake3_hex = blake3::hash(&bytes).to_hex().to_string();
    let receipt = serde_json::json!({
        "ok": true,
        "input": mopts.input,
        "vmfb_path": mopts.out_path.to_string_lossy(),
        "vmfb_bytes": vmfb_bytes,
        "blake3": blake3_hex,
        "compile_ms": compile_ms,
        "target_backend": mopts.backend,
    });
    let json = serde_json::to_string(&receipt)
        .map_err(|e| format!("failed to serialize minimodel-compile receipt: {e}"))?;
    println!("{json}");
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RunRetKind {
    Unit,
    Int,
    Ignored,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RunEntry {
    id: String,
    sym: String,
    ret_kind: RunRetKind,
}

fn mangle_fn_id(id: &str) -> String {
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

fn classify_run_ret(ty: &Type) -> Option<RunRetKind> {
    match ty {
        Type::Unit => Some(RunRetKind::Unit),
        Type::I32 | Type::U32 => Some(RunRetKind::Int),
        _ => None,
    }
}

fn select_run_entry(nodes: &[TopNode]) -> Result<RunEntry, String> {
    for node in nodes {
        if let TopNode::Fn(f) = node {
            if f.id == "demo.main" && f.inputs.is_empty() {
                if let Some(ret_kind) = classify_run_ret(&f.output.ty) {
                    return Ok(RunEntry {
                        id: f.id.clone(),
                        sym: mangle_fn_id(&f.id),
                        ret_kind,
                    });
                }
            }
        }
    }
    for node in nodes {
        if let TopNode::Fn(f) = node {
            if (f.id == "main" || f.id.ends_with(".main")) && f.inputs.is_empty() {
                if let Some(ret_kind) = classify_run_ret(&f.output.ty) {
                    return Ok(RunEntry {
                        id: f.id.clone(),
                        sym: mangle_fn_id(&f.id),
                        ret_kind,
                    });
                }
            }
        }
    }
    for node in nodes {
        if let TopNode::Fn(f) = node {
            if f.inputs.is_empty() {
                if let Some(ret_kind) = classify_run_ret(&f.output.ty) {
                    return Ok(RunEntry {
                        id: f.id.clone(),
                        sym: mangle_fn_id(&f.id),
                        ret_kind,
                    });
                }
            }
        }
    }
    for node in nodes {
        if let TopNode::Fn(f) = node {
            if f.id == "demo.hello_world" && f.inputs.is_empty() {
                return Ok(RunEntry {
                    id: f.id.clone(),
                    sym: mangle_fn_id(&f.id),
                    ret_kind: RunRetKind::Ignored,
                });
            }
        }
    }
    Err("no zero-arg runnable entry function found (expected demo.main, *.main, or a zero-arg fn returning i32/u32/Unit)".to_owned())
}

fn strip_emitted_main_shim(cpp: &str) -> String {
    const UNIT_SHIM: &str = "\nint main() {\n    aion_fn_demo__main();\n    return 0;\n}\n";
    const RET_SHIM: &str =
        "\nint main() {\n    return static_cast<int>(aion_fn_demo__main());\n}\n";
    if let Some(stripped) = cpp.strip_suffix(RET_SHIM) {
        stripped.to_owned()
    } else if let Some(stripped) = cpp.strip_suffix(UNIT_SHIM) {
        stripped.to_owned()
    } else {
        cpp.to_owned()
    }
}

fn render_run_bootstrap(entry: &RunEntry, trace: bool) -> String {
    let digest = blake3::hash(entry.id.as_bytes());
    let b = digest.as_bytes();
    let node_hash = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    let call_stmt = match entry.ret_kind {
        RunRetKind::Unit => format!("    {}();\n", entry.sym),
        RunRetKind::Int => format!("    aion_boot_rc = static_cast<int>({}());\n", entry.sym),
        RunRetKind::Ignored => format!("    (void){}();\n", entry.sym),
    };
    let trace_block = if trace {
        "    std::fprintf(\n\
             stderr,\n\
             \"{\\\"hwloc_cores\\\":%\" PRIu32 \",\\\"hwloc_l3_domains\\\":%\" PRIu32 \
             \",\\\"stencil_jit\\\":%s,\\\"flight_records\\\":%zu,\\\"arena_used\\\":%zu,\\\"exit_code\\\":%d}\\n\",\n\
             aion_boot_topo.physical_cores,\n\
             aion_boot_topo.l3_domains,\n\
             aion_boot_stencil_jit ? \"true\" : \"false\",\n\
             aion_boot_fr_records,\n\
             aion_boot_arena_used,\n\
             aion_boot_rc);\n"
    } else {
        "    (void)aion_boot_topo;\n\
             (void)aion_boot_stencil_jit;\n\
             (void)aion_boot_fr_records;\n\
             (void)aion_boot_arena_used;\n"
    };

    format!(
        "\n#include <cinttypes>\n\
         #include <cstddef>\n\
         #include <cstdint>\n\
         #include <cstdio>\n\
         #include \"aion_epoch_arena.h\"\n\
         #include \"aion_ffi_guard.h\"\n\
         #include \"aion_flight_recorder.h\"\n\
         #include \"aion_hwloc_probe.h\"\n\
         #include \"aion_stencil_baker.h\"\n\
         \n\
         int main() {{\n\
             AionCacheTopology aion_boot_topo{{}};\n\
             (void)aion_probe_hwloc_topology(&aion_boot_topo);\n\
             AionBakedStencil aion_boot_stencil{{}};\n\
             const std::int32_t aion_boot_stencil_rc =\n\
                 aion_stencil_bake_ge_threshold(&aion_boot_stencil, UINT64_C(4096));\n\
             const std::uint64_t aion_boot_stencil_hit =\n\
                 (aion_boot_stencil_rc == 0)\n\
                     ? aion_stencil_exec(&aion_boot_stencil, UINT64_C(4096))\n\
                     : UINT64_C(0);\n\
             const bool aion_boot_stencil_jit =\n\
                 (aion_boot_stencil_rc == 0 && aion_boot_stencil.is_jit_x86_64 != 0 &&\n\
                  aion_boot_stencil_hit == UINT64_C(1));\n\
             aion_stencil_free(&aion_boot_stencil);\n\
             AionEpochArena aion_boot_arena{{}};\n\
             (void)aion_arena_init(&aion_boot_arena, static_cast<std::size_t>(4096u));\n\
             aion_arena_reset(&aion_boot_arena);\n\
             AionFlightAtomicU64 aion_boot_fr_slots[64]{{}};\n\
             AionFlightRing aion_boot_fr{{}};\n\
             (void)aion_fr_init(&aion_boot_fr, aion_boot_fr_slots, static_cast<std::size_t>(64u));\n\
             const std::uint32_t aion_boot_entry_hash = UINT32_C({node_hash});\n\
             aion_fr_record(&aion_boot_fr, aion_boot_entry_hash,\n\
                            static_cast<std::uint16_t>(0u), static_cast<std::uint16_t>(1u));\n\
             int aion_boot_rc = 0;\n\
         {call_stmt}\
             aion_fr_record(&aion_boot_fr, aion_boot_entry_hash,\n\
                            static_cast<std::uint16_t>(0u),\n\
                            static_cast<std::uint16_t>(aion_boot_rc & 0xFFFF));\n\
             const std::size_t aion_boot_fr_records = aion_fr_count(&aion_boot_fr);\n\
             const std::size_t aion_boot_arena_used = aion_arena_used(&aion_boot_arena);\n\
             aion_arena_destroy(&aion_boot_arena);\n\
         {trace_block}\
             return aion_boot_rc;\n\
         }}\n"
    )
}

fn run_checked_cmd(cmd: &mut Command, label: &str) -> Result<(), String> {
    let output = cmd
        .output()
        .map_err(|e| format!("{label}: failed to invoke compiler: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("{label}: failed ({}): {}", output.status, stderr.trim()));
    }
    Ok(())
}

fn write_run_file(path: &Path, content: &str) -> Result<(), String> {
    fs::write(path, content).map_err(|e| format!("failed to write {}: {e}", path.display()))
}

fn run_module_cmd(nodes: &[TopNode], ropts: RunCliArgs<'_>) -> Result<(), CliError> {
    verify_effect_lattice(nodes).map_err(|diag| diag.to_json_capped())?;
    let entry = select_run_entry(nodes)?;
    let cg_opts = CodegenOptions {
        opt_level: "O2".to_owned(),
        march: ropts.march.map(str::to_owned),
        default_tier: CodegenTier::Tier2FuzzSanitized,
        ..CodegenOptions::default()
    };
    let emitted = aion_codegen_cpu::emit_cpp23_with_options(nodes, ropts.file, &cg_opts)
        .map_err(|diag| diag.to_json_capped())?;
    let mut full_cpp = strip_emitted_main_shim(&emitted);
    full_cpp.push_str(&render_run_bootstrap(&entry, ropts.trace));

    let run_dir = Path::new(DEFAULT_RUN_DIR);
    fs::create_dir_all(run_dir)
        .map_err(|e| format!("failed to create {}: {e}", run_dir.display()))?;

    let headers: [(&str, &str); 7] = [
        ("aion_std_io.h", aion_runtime::runtime_h_source()),
        ("aion_rt_helpers.hpp", aion_runtime::runtime_helpers_hpp_source()),
        ("aion_hwloc_probe.h", aion_runtime::hwloc_probe_h_source()),
        ("aion_stencil_baker.h", aion_runtime::stencil_baker_h_source()),
        ("aion_flight_recorder.h", aion_runtime::flight_recorder_h_source()),
        ("aion_epoch_arena.h", aion_runtime::epoch_arena_h_source()),
        ("aion_ffi_guard.h", aion_runtime::ffi_guard_h_source()),
    ];
    for (name, content) in headers {
        write_run_file(&run_dir.join(name), content)?;
    }

    let c_sources: [(&str, &str); 6] = [
        ("aion_hwloc_probe", aion_runtime::hwloc_probe_c_source()),
        ("aion_stencil_baker", aion_runtime::stencil_baker_c_source()),
        ("aion_flight_recorder", aion_runtime::flight_recorder_c_source()),
        ("aion_epoch_arena", aion_runtime::epoch_arena_c_source()),
        ("aion_ffi_guard", aion_runtime::ffi_guard_c_source()),
        ("aion_std_io", aion_runtime::runtime_c_source()),
    ];
    let mut obj_paths = Vec::with_capacity(c_sources.len() + 1);
    for (stem, content) in c_sources {
        let c_path = run_dir.join(format!("{stem}.c"));
        let obj_path = run_dir.join(format!("{stem}.o"));
        write_run_file(&c_path, content)?;
        let mut c_cmd = Command::new("clang");
        c_cmd.arg("-std=c17").arg("-O2");
        if let Some(march) = ropts.march {
            c_cmd.arg(format!("-march={march}"));
        }
        c_cmd
            .arg("-Wall")
            .arg("-Wextra")
            .arg("-Werror")
            .arg("-I")
            .arg(run_dir)
            .arg("-c")
            .arg(&c_path)
            .arg("-o")
            .arg(&obj_path);
        run_checked_cmd(&mut c_cmd, &format!("clang.{stem}"))?;
        obj_paths.push(obj_path);
    }

    let cpp_path = run_dir.join("run_main.cpp");
    let cpp_obj = run_dir.join("run_main.o");
    let exe_path = run_dir.join("aion_run_bin");
    write_run_file(&cpp_path, &full_cpp)?;

    let mut cpp_cmd = Command::new("clang++");
    cpp_cmd.arg("-std=c++23").arg("-O2").arg("-ffp-contract=off");
    if let Some(march) = ropts.march {
        cpp_cmd.arg(format!("-march={march}"));
    }
    cpp_cmd
        .arg("-Wall")
        .arg("-Wextra")
        .arg("-Werror")
        .arg("-I")
        .arg(run_dir)
        .arg("-c")
        .arg(&cpp_path)
        .arg("-o")
        .arg(&cpp_obj);
    run_checked_cmd(&mut cpp_cmd, "clang++.run_main")?;
    obj_paths.push(cpp_obj);

    let mut link_cmd = Command::new("clang++");
    for obj in &obj_paths {
        link_cmd.arg(obj);
    }
    link_cmd.arg("-ldl").arg("-o").arg(&exe_path);
    run_checked_cmd(&mut link_cmd, "clang++.run_link")?;

    if ropts.route {
        let decisions = aion_codegen_accel::route_module(
            nodes,
            1_048_576,
            aion_codegen_accel::Residency::Host,
            false,
        );
        let payload = serde_json::json!({ "route": decisions });
        let json = serde_json::to_string(&payload)
            .map_err(|e| format!("failed to serialize route decisions: {e}"))?;
        eprintln!("{json}");
    }

    let status = Command::new(&exe_path)
        .status()
        .map_err(|e| format!("failed to execute {}: {e}", exe_path.display()))?;
    if status.success() {
        Ok(())
    } else {
        let code = status.code().unwrap_or(1).clamp(1, 255) as u8;
        Err(CliError::Code(code))
    }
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
    eprintln!("  aion route <file.aion> [--bytes=<N>] [--residency=host|vram|cold] [--gpu-saturated]");
    eprintln!("  aion verify <file.aion> [--esbmc-timeout-ms=N] [--no-fuzz] [--no-esbmc] [--no-shadow] [--json]");
    eprintln!("  aion build <file.aion> -o <exe> [--verify] [--opt=O2|O3] [--march=<cpu>] [--esbmc-timeout-ms=N]");
    eprintln!("  aion build-mix <file.aim> (-o <exe> | --lib [--out-dir=<dir>]) [--verify] [--opt=O2|O3] [--march=<cpu>] [--esbmc-timeout-ms=N]");
    eprintln!("  aion run <file.aion> [--trace] [--route] [--march=<cpu>]");
    eprintln!("  aion minimodel-compile <input.mlir> [--out=<model.vmfb>] [--backend=llvm-cpu]");
    eprintln!("  aion upgrade <file.aion> --to-epoch=<N> [--receipt]");
    eprintln!("  aion import-header <foo.h> --lib=<id> --semver=<range> [--effect=<cap>]...");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn parses_import_header_repeatable_effects() {
        let a = args(&[
            "foo.h",
            "--lib=foo",
            "--semver=^1.0.0",
            "--effect=io.fs",
            "--effect",
            "ffi.external",
        ]);
        let parsed = parse_import_header_args(&a).expect("parses repeatable --effect");
        assert_eq!(parsed.header, "foo.h");
        assert_eq!(parsed.lib_id, "foo");
        assert_eq!(parsed.semver, "^1.0.0");
        assert_eq!(
            parsed.effects,
            vec!["io.fs".to_owned(), "ffi.external".to_owned()]
        );

        let empty = args(&["foo.h", "--lib=foo", "--semver=^1.0.0", "--effect="]);
        assert!(parse_import_header_args(&empty).is_err());
    }

    #[test]
    fn parses_upgrade_and_run_args() {
        let ua = args(&["mod.aion", "--to-epoch=2", "--receipt"]);
        let up = parse_upgrade_args(&ua).expect("parses upgrade args");
        assert_eq!(up.file, "mod.aion");
        assert_eq!(up.to_epoch, 2);
        assert!(up.receipt);
        assert!(parse_upgrade_args(&args(&["mod.aion"])).is_err());

        let ra = args(&["mod.aion", "--trace", "--route", "--march=x86-64-v3"]);
        let rp = parse_run_args(&ra).expect("parses run args");
        assert_eq!(rp.file, "mod.aion");
        assert!(rp.trace);
        assert!(rp.route);
        assert_eq!(rp.march, Some("x86-64-v3"));
        let ra_default = args(&["mod.aion"]);
        let rp_default = parse_run_args(&ra_default).expect("parses default run args");
        assert!(!rp_default.trace);
        assert!(!rp_default.route);
        assert_eq!(rp_default.march, None);
        assert!(parse_run_args(&args(&["mod.aion", "--march="])).is_err());
    }

    #[test]
    fn strips_emitted_main_shim_and_selects_entry() {
        let sample = "// hdr\nint main() {\n    return static_cast<int>(aion_fn_demo__main());\n}\n";
        assert_eq!(strip_emitted_main_shim(sample), "// hdr");

        let unit = "// hdr\nint main() {\n    aion_fn_demo__main();\n    return 0;\n}\n";
        assert_eq!(strip_emitted_main_shim(unit), "// hdr");

        let untouched = "// hdr\nstd::int32_t aion_fn_foo__bar() noexcept { return 0; }\n";
        assert_eq!(strip_emitted_main_shim(untouched), untouched);

        let src = "\
@epoch(1)
@intent(\"Return 7\")
@provenance(human,1,aion.test)
@effects(pure)
@fp(strict)
fn demo.main()->rc:i32{
  return i32(7);
}
";
        let nodes = parse_aion_module(src).expect("parses");
        let entry = select_run_entry(&nodes).expect("selects entry");
        assert_eq!(entry.id, "demo.main");
        assert_eq!(entry.sym, "aion_fn_demo__main");
        assert_eq!(entry.ret_kind, RunRetKind::Int);

        let boot = render_run_bootstrap(&entry, true);
        assert!(boot.contains("aion_probe_hwloc_topology"));
        assert!(boot.contains("aion_stencil_bake_ge_threshold"));
        assert!(boot.contains("aion_fr_init"));
        assert!(boot.contains("aion_arena_init"));
        assert!(boot.contains("hwloc_cores"));
        assert!(boot.contains("stencil_jit"));
        assert!(boot.contains("flight_records"));
        assert!(boot.contains("arena_used"));
        assert!(boot.contains("exit_code"));
    }

    #[test]
    fn parses_minimodel_compile_args_and_defaults() {
        let defaults = args(&["models/linear_scale.mlir"]);
        let parsed =
            parse_minimodel_compile_args(&defaults).expect("parses default minimodel-compile args");
        assert_eq!(parsed.input, "models/linear_scale.mlir");
        assert_eq!(
            parsed.out_path,
            PathBuf::from("/opt/aion-build/minimodels/linear_scale.vmfb")
        );
        assert_eq!(parsed.backend, "llvm-cpu");

        let explicit = args(&[
            "dir/my model.mlir",
            "--out=/tmp/custom dir/out.vmfb",
            "--backend=vulkan-spirv",
        ]);
        let parsed_explicit =
            parse_minimodel_compile_args(&explicit).expect("parses explicit --out and --backend");
        assert_eq!(parsed_explicit.input, "dir/my model.mlir");
        assert_eq!(parsed_explicit.out_path, PathBuf::from("/tmp/custom dir/out.vmfb"));
        assert_eq!(parsed_explicit.backend, "vulkan-spirv");

        let space_flags = args(&[
            "a.mlir",
            "--out",
            "/tmp/b.vmfb",
            "--backend",
            "llvm-cpu",
        ]);
        let parsed_space =
            parse_minimodel_compile_args(&space_flags).expect("parses space-separated flags");
        assert_eq!(parsed_space.out_path, PathBuf::from("/tmp/b.vmfb"));
        assert_eq!(parsed_space.backend, "llvm-cpu");

        assert!(parse_minimodel_compile_args(&args(&[])).is_err());
        assert!(parse_minimodel_compile_args(&args(&["--backend=llvm-cpu"])).is_err());
        assert!(parse_minimodel_compile_args(&args(&["a.mlir", "--out="])).is_err());
        assert!(parse_minimodel_compile_args(&args(&["a.mlir", "--backend="])).is_err());
        assert!(parse_minimodel_compile_args(&args(&["a.mlir", "--bogus"])).is_err());
        assert!(parse_minimodel_compile_args(&args(&["a.mlir", "b.mlir"])).is_err());
    }

    #[test]
    fn parses_route_args_and_flags() {
        let defaults = args(&["kernels.aion"]);
        let parsed = parse_route_args(&defaults).expect("parses default route args");
        assert_eq!(parsed.file, "kernels.aion");
        assert_eq!(parsed.bytes, 1_048_576);
        assert_eq!(parsed.residency, aion_codegen_accel::Residency::Host);
        assert!(!parsed.gpu_saturated);

        let eq_flags = args(&[
            "kernels.aion",
            "--bytes=8388608",
            "--residency=vram",
            "--gpu-saturated",
        ]);
        let parsed_eq = parse_route_args(&eq_flags).expect("parses = route flags");
        assert_eq!(parsed_eq.file, "kernels.aion");
        assert_eq!(parsed_eq.bytes, 8_388_608);
        assert_eq!(parsed_eq.residency, aion_codegen_accel::Residency::Vram);
        assert!(parsed_eq.gpu_saturated);

        let space_flags = args(&[
            "--bytes",
            "65536",
            "--residency",
            "cold",
            "kernels.aion",
        ]);
        let parsed_space = parse_route_args(&space_flags).expect("parses space route flags");
        assert_eq!(parsed_space.file, "kernels.aion");
        assert_eq!(parsed_space.bytes, 65_536);
        assert_eq!(parsed_space.residency, aion_codegen_accel::Residency::Cold);
        assert!(!parsed_space.gpu_saturated);

        assert!(parse_route_args(&args(&[])).is_err());
        assert!(parse_route_args(&args(&["--gpu-saturated"])).is_err());
        assert!(parse_route_args(&args(&["a.aion", "--bytes=nope"])).is_err());
        assert!(parse_route_args(&args(&["a.aion", "--residency=tpu"])).is_err());
        assert!(parse_route_args(&args(&["a.aion", "--bogus"])).is_err());
        assert!(parse_route_args(&args(&["a.aion", "b.aion"])).is_err());
    }
}
