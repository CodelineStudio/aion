// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//! `aion` CLI & MCP server entry point (`v0.1` bootstrap).

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use aion_ir::{
    TopNode, compute_node_hashes, encode_b2_obj, format_aion_module, parse_aion_module,
    verify_effect_lattice,
};

const DEFAULT_GEN_DIR: &str = "/opt/aion-build/gen";

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("{msg}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        print_usage();
        return Err("missing subcommand".to_owned());
    };

    match cmd {
        "--version" | "-V" => {
            println!("aion 0.1.0");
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
        "view" => {
            let file = require_arg(&args, 1, "usage: aion view <file.aion> --lang=cpp23")?;
            let lang = parse_lang_flag(&args[2..])?;
            if lang != "cpp23" {
                return Err(format!("unsupported view language: {lang} (expected cpp23)"));
            }
            let nodes = load_module(file)?;
            let cpp = aion_codegen_cpu::emit_cpp23(&nodes, file)
                .map_err(|diag| diag.to_json_capped())?;
            print!("{cpp}");
            Ok(())
        }
        "build" => {
            let (file, out_exe) = parse_build_args(&args[1..])?;
            let nodes = load_module(file)?;
            verify_effect_lattice(&nodes).map_err(|diag| diag.to_json_capped())?;
            let built = aion_codegen_cpu::build_native_executable(
                &nodes,
                file,
                &out_exe,
                Path::new(DEFAULT_GEN_DIR),
            )?;
            println!("{}", built.display());
            Ok(())
        }
        other => {
            print_usage();
            Err(format!("unknown subcommand: {other}"))
        }
    }
}

fn require_arg<'a>(args: &'a [String], idx: usize, usage: &str) -> Result<&'a str, String> {
    args.get(idx)
        .map(String::as_str)
        .ok_or_else(|| usage.to_owned())
}

fn parse_lang_flag(rest: &[String]) -> Result<&str, String> {
    match rest {
        [arg] => arg.strip_prefix("--lang=").ok_or_else(|| {
            format!("unexpected argument '{arg}' (usage: aion view <file.aion> --lang=cpp23)")
        }),
        [flag, val] if flag == "--lang" => Ok(val.as_str()),
        [] => Err("missing --lang=cpp23 (usage: aion view <file.aion> --lang=cpp23)".to_owned()),
        _ => Err("usage: aion view <file.aion> --lang=cpp23".to_owned()),
    }
}

fn parse_build_args(rest: &[String]) -> Result<(&str, PathBuf), String> {
    let mut file: Option<&str> = None;
    let mut out_exe: Option<PathBuf> = None;
    let mut i = 0;
    while i < rest.len() {
        let arg = rest[i].as_str();
        if arg == "-o" {
            let val = rest
                .get(i + 1)
                .ok_or_else(|| "usage: aion build <file.aion> -o <exe>".to_owned())?;
            out_exe = Some(PathBuf::from(val));
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--out=") {
            out_exe = Some(PathBuf::from(val));
            i += 1;
        } else if arg.starts_with('-') {
            return Err(format!(
                "unexpected flag '{arg}' (usage: aion build <file.aion> -o <exe>)"
            ));
        } else if file.is_none() {
            file = Some(arg);
            i += 1;
        } else {
            return Err(format!(
                "unexpected positional argument '{arg}' (usage: aion build <file.aion> -o <exe>)"
            ));
        }
    }

    let file = file.ok_or_else(|| "usage: aion build <file.aion> -o <exe>".to_owned())?;
    let out_exe = out_exe.ok_or_else(|| "usage: aion build <file.aion> -o <exe>".to_owned())?;
    Ok((file, out_exe))
}

fn load_module(path: &str) -> Result<Vec<TopNode>, String> {
    let src = fs::read_to_string(path).map_err(|e| format!("failed to read {path}: {e}"))?;
    parse_aion_module(&src).map_err(|diag| diag.to_json_capped())
}

fn print_usage() {
    eprintln!("aion 0.1.0");
    eprintln!("usage:");
    eprintln!("  aion fmt <file.aion>");
    eprintln!("  aion hash <file.aion>");
    eprintln!("  aion b2 <file.aion>");
    eprintln!("  aion view <file.aion> --lang=cpp23");
    eprintln!("  aion build <file.aion> -o <exe>");
}
