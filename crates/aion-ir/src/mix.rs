// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//! `.aim` Mix manifest loader with strict path safety, symlink rejection,
//! duplicate node ID checks, and cross-file effect-lattice verification.

use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Read};
use std::path::{Component, Path};

use serde::{Deserialize, Serialize};

use crate::{AionDiagnostic, LANG_EPOCH, TopNode, parse_aion_module, verify_effect_lattice};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MixManifest {
    pub lang_epoch: u32,
    pub name: String,
    pub nodes: Vec<String>,
    pub tags: Vec<String>,
}

fn mix_diag(
    error_code: &str,
    node_id: &str,
    detail: serde_json::Value,
    repair: &str,
) -> AionDiagnostic {
    AionDiagnostic {
        error_code: error_code.to_string(),
        node_id: node_id.to_string(),
        violated_clause_idx: -1,
        minimal_counterexample_inputs: detail,
        suggested_ast_repair_op: repair.to_string(),
    }
}

fn validate_safe_rel_ain_path(rel: &str) -> Result<(), AionDiagnostic> {
    if rel.is_empty() {
        return Err(mix_diag(
            "MIX_INVALID_PATH",
            rel,
            serde_json::json!({ "reason": "empty" }),
            "use_relative_ain_path",
        ));
    }
    if rel.contains('\0') {
        return Err(mix_diag(
            "MIX_INVALID_PATH",
            rel,
            serde_json::json!({ "reason": "nul_byte" }),
            "remove_nul_from_path",
        ));
    }
    if rel.contains('\\') {
        return Err(mix_diag(
            "MIX_INVALID_PATH",
            rel,
            serde_json::json!({ "reason": "backslash" }),
            "use_forward_slash_relative_path",
        ));
    }
    if rel.starts_with('/') || Path::new(rel).is_absolute() {
        return Err(mix_diag(
            "MIX_ABSOLUTE_PATH_REJECTED",
            rel,
            serde_json::json!({ "path": rel }),
            "use_relative_ain_path",
        ));
    }
    if !rel.ends_with(".ain") {
        return Err(mix_diag(
            "MIX_INVALID_EXTENSION",
            rel,
            serde_json::json!({ "path": rel }),
            "use_ain_extension",
        ));
    }

    for seg in rel.split('/') {
        if seg.is_empty() || seg == "." {
            return Err(mix_diag(
                "MIX_INVALID_PATH",
                rel,
                serde_json::json!({ "path": rel, "segment": seg }),
                "normalize_relative_path",
            ));
        }
        if seg == ".." {
            return Err(mix_diag(
                "MIX_PATH_TRAVERSAL_REJECTED",
                rel,
                serde_json::json!({ "path": rel }),
                "remove_parent_dir_segments",
            ));
        }
    }

    for comp in Path::new(rel).components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err(mix_diag(
                "MIX_PATH_TRAVERSAL_REJECTED",
                rel,
                serde_json::json!({ "path": rel }),
                "use_normal_relative_segments",
            ));
        }
    }

    Ok(())
}

fn read_regular_file_no_follow(path: &Path) -> io::Result<String> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Linux `O_NOFOLLOW`:
        // - aarch64: 0o100000 (`/usr/aarch64-linux-gnu/include/bits/fcntl.h`, `asm/fcntl.h`)
        // - x86_64:  0o400000 (`/usr/include/x86_64-linux-gnu/bits/fcntl-linux.h`)
        #[cfg(target_arch = "aarch64")]
        const O_NOFOLLOW: i32 = 0o100000;
        #[cfg(not(target_arch = "aarch64"))]
        const O_NOFOLLOW: i32 = 0o400000;
        opts.custom_flags(O_NOFOLLOW);
    }
    let mut file = opts.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path is not a regular file",
        ));
    }
    let mut buf = String::new();
    file.read_to_string(&mut buf)?;
    Ok(buf)
}

/// Load a `.aim` Mix manifest and all referenced `.ain` node files from the manifest directory.
///
/// Rejects `..` traversal segments, absolute paths, symlinks (`symlink_metadata` + `O_NOFOLLOW`),
/// duplicate top-level node IDs, and effect-lattice violations.
pub fn load_mix_manifest(path: &Path) -> Result<(MixManifest, Vec<TopNode>), AionDiagnostic> {
    let manifest_meta = fs::symlink_metadata(path).map_err(|e| {
        mix_diag(
            "MIX_MANIFEST_IO_ERROR",
            "",
            serde_json::json!({ "err": e.to_string() }),
            "ensure_manifest_exists",
        )
    })?;
    if manifest_meta.file_type().is_symlink() {
        return Err(mix_diag(
            "MIX_SYMLINK_REJECTED",
            "",
            serde_json::json!({ "target": "manifest" }),
            "replace_symlink_with_regular_file",
        ));
    }
    if !manifest_meta.file_type().is_file() {
        return Err(mix_diag(
            "MIX_MANIFEST_NOT_FILE",
            "",
            serde_json::json!({ "target": "manifest" }),
            "use_regular_manifest_file",
        ));
    }

    let manifest_text = read_regular_file_no_follow(path).map_err(|e| {
        mix_diag(
            "MIX_MANIFEST_IO_ERROR",
            "",
            serde_json::json!({ "err": e.to_string() }),
            "ensure_manifest_readable_utf8",
        )
    })?;
    let manifest: MixManifest = serde_json::from_str(&manifest_text).map_err(|e| {
        mix_diag(
            "MIX_MANIFEST_PARSE_ERROR",
            "",
            serde_json::json!({ "err": e.to_string() }),
            "fix_aim_manifest_json",
        )
    })?;

    if manifest.lang_epoch != LANG_EPOCH {
        return Err(mix_diag(
            "MIX_INVALID_EPOCH",
            &manifest.name,
            serde_json::json!({ "epoch": manifest.lang_epoch, "expected": LANG_EPOCH }),
            "set_lang_epoch_to_1",
        ));
    }
    if manifest.name.is_empty() {
        return Err(mix_diag(
            "MIX_INVALID_NAME",
            "",
            serde_json::json!({ "reason": "empty_name" }),
            "provide_non_empty_mix_name",
        ));
    }

    let base_dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };

    let mut all_nodes = Vec::new();
    let mut seen_ids = BTreeSet::new();

    for rel in &manifest.nodes {
        validate_safe_rel_ain_path(rel)?;

        let mut cur = base_dir.to_path_buf();
        let segments: Vec<&str> = rel.split('/').collect();
        for (idx, seg) in segments.iter().enumerate() {
            cur.push(seg);
            let meta = fs::symlink_metadata(&cur).map_err(|e| {
                mix_diag(
                    "MIX_NODE_IO_ERROR",
                    rel,
                    serde_json::json!({ "err": e.to_string() }),
                    "ensure_ain_file_exists",
                )
            })?;
            if meta.file_type().is_symlink() {
                return Err(mix_diag(
                    "MIX_SYMLINK_REJECTED",
                    rel,
                    serde_json::json!({ "path": rel }),
                    "replace_symlink_with_regular_file",
                ));
            }
            if idx + 1 < segments.len() {
                if !meta.file_type().is_dir() {
                    return Err(mix_diag(
                        "MIX_NODE_NOT_FILE",
                        rel,
                        serde_json::json!({ "path": rel }),
                        "use_directory_for_parent_segment",
                    ));
                }
            } else if !meta.file_type().is_file() {
                return Err(mix_diag(
                    "MIX_NODE_NOT_FILE",
                    rel,
                    serde_json::json!({ "path": rel }),
                    "use_regular_ain_file",
                ));
            }
        }

        let src = read_regular_file_no_follow(&cur).map_err(|e| {
            mix_diag(
                "MIX_NODE_IO_ERROR",
                rel,
                serde_json::json!({ "err": e.to_string() }),
                "ensure_ain_readable_utf8",
            )
        })?;
        let parsed = parse_aion_module(&src)?;
        for node in parsed {
            if !seen_ids.insert(node.id().to_string()) {
                return Err(mix_diag(
                    "MIX_DUPLICATE_NODE_ID",
                    node.id(),
                    serde_json::json!({ "file": rel, "id": node.id() }),
                    "rename_duplicate_node_id",
                ));
            }
            all_nodes.push(node);
        }
    }

    verify_effect_lattice(&all_nodes)?;
    Ok((manifest, all_nodes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn make_temp_dir(label: &str) -> PathBuf {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "aion_mix_test_{label}_{}_{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn loads_valid_mix_manifest_and_two_ain_files() {
        let dir = make_temp_dir("valid");
        let node_a = "\
@epoch(1)
@intent(\"State enum\")
@provenance(human,1,aion.test)
@effects(pure)
enum ab.State:u8{
  Idle=0,
  Running(u32)=1,
  Fault(i32)=2,
}
";
        let node_b = "\
@epoch(1)
@intent(\"Helper step function\")
@provenance(human,1,aion.test)
@effects(pure)
@fp(strict)
fn ab.id_state(s:ab.State)->out:ab.State{
  return s;
}
";
        fs::write(dir.join("types.ain"), node_a).expect("write types.ain");
        fs::write(dir.join("step.ain"), node_b).expect("write step.ain");

        let manifest = MixManifest {
            lang_epoch: LANG_EPOCH,
            name: "ab_mix".to_string(),
            nodes: vec!["types.ain".to_string(), "step.ain".to_string()],
            tags: vec!["wave5".to_string(), "abi".to_string()],
        };
        let aim_path = dir.join("ab.aim");
        fs::write(&aim_path, serde_json::to_string_pretty(&manifest).expect("json"))
            .expect("write aim");

        let (loaded, nodes) = load_mix_manifest(&aim_path).expect("mix loads");
        assert_eq!(loaded, manifest);
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].id(), "ab.State");
        assert_eq!(nodes[1].id(), "ab.id_state");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_traversal_absolute_and_backslash_paths() {
        let dir = make_temp_dir("bad_paths");
        let aim_path = dir.join("bad.aim");

        for bad in ["../escape.ain", "sub/../a.ain", "/abs/a.ain", "sub\\a.ain", "a.aion"] {
            let manifest = MixManifest {
                lang_epoch: LANG_EPOCH,
                name: "bad".to_string(),
                nodes: vec![bad.to_string()],
                tags: vec![],
            };
            fs::write(&aim_path, serde_json::to_string(&manifest).expect("json"))
                .expect("write bad aim");
            assert!(
                load_mix_manifest(&aim_path).is_err(),
                "expected rejection for path {bad:?}"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_duplicate_ids_and_effect_violations() {
        let dir = make_temp_dir("dup_eff");
        let dup_src = "\
@epoch(1)
@intent(\"Dup\")
@provenance(human,1,t)
@effects(pure)
@fp(strict)
fn d.same()->out:u32{
  return u32(1);
}
";
        fs::write(dir.join("a.ain"), dup_src).expect("write a.ain");
        fs::write(dir.join("b.ain"), dup_src).expect("write b.ain");
        let dup_manifest = MixManifest {
            lang_epoch: LANG_EPOCH,
            name: "dup".to_string(),
            nodes: vec!["a.ain".to_string(), "b.ain".to_string()],
            tags: vec![],
        };
        let dup_aim = dir.join("dup.aim");
        fs::write(&dup_aim, serde_json::to_string(&dup_manifest).expect("json"))
            .expect("write dup.aim");
        assert_eq!(
            load_mix_manifest(&dup_aim).unwrap_err().error_code,
            "MIX_DUPLICATE_NODE_ID"
        );

        let ext_src = "\
@epoch(1)
@intent(\"External\")
@provenance(architect,1,t)
@effects(ffi.external)
extern \"AionAbiV1\" lib(aion_std_io,\"^1.0.0\") sym(\"aion_ping\") trampoline(noexcept_catch_status) fn io.ping(x:i32)->rc:i32;
";
        let pure_caller = "\
@epoch(1)
@intent(\"Illegal pure caller\")
@provenance(human,1,t)
@effects(pure)
@fp(strict)
fn d.call()->rc:i32{
  return io.ping(i32(0));
}
";
        fs::write(dir.join("ext.ain"), ext_src).expect("write ext.ain");
        fs::write(dir.join("caller.ain"), pure_caller).expect("write caller.ain");
        let eff_manifest = MixManifest {
            lang_epoch: LANG_EPOCH,
            name: "eff".to_string(),
            nodes: vec!["ext.ain".to_string(), "caller.ain".to_string()],
            tags: vec![],
        };
        let eff_aim = dir.join("eff.aim");
        fs::write(&eff_aim, serde_json::to_string(&eff_manifest).expect("json"))
            .expect("write eff.aim");
        assert_eq!(
            load_mix_manifest(&eff_aim).unwrap_err().error_code,
            "EFFECT_VIOLATION"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_unknown_fields_in_mix_manifest() {
        let dir = make_temp_dir("unknown_fields");
        let aim_path = dir.join("extra.aim");
        let raw = r#"{"lang_epoch":1,"name":"extra","nodes":[],"tags":[],"unexpected":true}"#;
        fs::write(&aim_path, raw).expect("write extra.aim");

        let err = load_mix_manifest(&aim_path).unwrap_err();
        assert_eq!(err.error_code, "MIX_MANIFEST_PARSE_ERROR");
        assert!(
            err.minimal_counterexample_inputs
                .to_string()
                .contains("unknown field"),
            "expected unknown field error, got {err:?}"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
