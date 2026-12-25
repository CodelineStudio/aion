// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
//! Verified AION idiom database with builtin measurements and optional JSONL store.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use serde::{Deserialize, Serialize};

/// A verified AION idiom entry backed by measured silicon or SMT proof evidence.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IdiomEntry {
    pub id: String,
    pub intent_sig: String,
    pub ast_pattern: String,
    pub target_silicon: String,
    pub metric_name: String,
    pub metric_value: f64,
    pub unit: String,
    pub verified_tier: String,
}

/// Return the builtin verified idioms seeded from real measured benchmarks and SMT proofs.
pub fn builtin_verified_idioms() -> Vec<IdiomEntry> {
    vec![
        IdiomEntry {
            id: "vec.dot_f32_avx512".to_owned(),
            intent_sig: "Compute f32 dot product using explicit 16-lane AVX-512 SIMD with scalar tail (N=4096 median-of-9)".to_owned(),
            ast_pattern: "for i in 0..n/16: vacc = simd::vfma<f32,16>(simd::vload<f32,16>(a,i*16),simd::vload<f32,16>(b,i*16),vacc); acc = simd::vreduce_add<f32,16>(vacc) + scalar_tail".to_owned(),
            target_silicon: "znver4-avx512".to_owned(),
            metric_name: "latency_n4096_median_of_9".to_owned(),
            metric_value: 180.0,
            unit: "ns".to_owned(),
            verified_tier: "Tier2FuzzSanitized".to_owned(),
        },
        IdiomEntry {
            id: "crc32c.byte_tableless".to_owned(),
            intent_sig: "Update reflected Castagnoli CRC32C (0x82F63B78) byte-by-byte without lookup table".to_owned(),
            ast_pattern: "c = xor(crc, cast<u32>(b)); for k in 0..8: c = if(and(c,1)!=0){xor(shr_u(c,1),2197175160)}else{shr_u(c,1)}".to_owned(),
            target_silicon: "znver4".to_owned(),
            metric_name: "throughput".to_owned(),
            metric_value: 550.2,
            unit: "MB/s".to_owned(),
            verified_tier: "Tier2FuzzSanitized".to_owned(),
        },
        IdiomEntry {
            id: "lz4.decompress_block_safe".to_owned(),
            intent_sig: "Decompress raw LZ4 block into SliceMut<u8> with strict overflow-trapped bounds checks".to_owned(),
            ast_pattern: "while(ip<src_len): decode token/ext_len with @max_iters/@decreases; bounds-checked literal copy; offset check; overlapping match copy".to_owned(),
            target_silicon: "znver4".to_owned(),
            metric_name: "throughput".to_owned(),
            metric_value: 1666.1,
            unit: "MB/s".to_owned(),
            verified_tier: "Tier2FuzzSanitized".to_owned(),
        },
        IdiomEntry {
            id: "lz4.decompress_block_simd16".to_owned(),
            intent_sig: "Decompress raw LZ4 block with 16B SIMD bulk copy fast path (offset>=16 guard, compressible big_clen=338 block)".to_owned(),
            ast_pattern: "for li in 0..lit_len/16: simd::vstore<u8,16>(dst,op+li*16,simd::vload<u8,16>(src,ip+li*16)); if(offset>=16){for mi in 0..match_len/16: simd::vstore<u8,16>(dst,op+mi*16,simd::vload<u8,16>(dst,match_pos+mi*16))}else{byte copy}; scalar tails".to_owned(),
            target_silicon: "znver4".to_owned(),
            metric_name: "throughput".to_owned(),
            metric_value: 12639.9,
            unit: "MB/s".to_owned(),
            verified_tier: "Tier2FuzzSanitized".to_owned(),
        },
        IdiomEntry {
            id: "math.safe_inc_bounded".to_owned(),
            intent_sig: "Increment bounded signed i32 (0 <= x < 1000) with overflow-free SMT proof".to_owned(),
            ast_pattern: "@requires(x>=0 && x<1000) @ensures(out==x+1) alu::add<i32>(x,i32(1))[overflow=trap]".to_owned(),
            target_silicon: "esbmc-8.9.0".to_owned(),
            metric_name: "proof_time".to_owned(),
            metric_value: 541.0,
            unit: "ms".to_owned(),
            verified_tier: "Tier1SmtProved".to_owned(),
        },
        IdiomEntry {
            id: "lz4.decompress_block_simd_v2_json".to_owned(),
            intent_sig: "64 KiB json_text corpus median-of-7, memcpy vload/vstore + 8B/4B paths".to_owned(),
            ast_pattern: "if(src_len==0){return -1}; memcpy vload/vstore with 16B/8B/4B literal and match fast paths + scalar tails".to_owned(),
            target_silicon: "znver4".to_owned(),
            metric_name: "throughput".to_owned(),
            metric_value: 2480.5,
            unit: "MB/s".to_owned(),
            verified_tier: "Tier2FuzzSanitized".to_owned(),
        },
        IdiomEntry {
            id: "iree.linear_scale_4xf32".to_owned(),
            intent_sig: "IREE 3.15.0 VMFB 10501B, max_abs_err=0.0".to_owned(),
            ast_pattern: "linear_scale_4xf32 compiled via IREE 3.15.0 to VMFB (10501B) and executed on llvm-cpu-local-task".to_owned(),
            target_silicon: "llvm-cpu-local-task".to_owned(),
            metric_name: "latency".to_owned(),
            metric_value: 27.708,
            unit: "us".to_owned(),
            verified_tier: "Tier2FuzzSanitized".to_owned(),
        },
    ]
}

/// Query builtin verified idioms plus an optional JSONL store file.
///
/// Performs case-insensitive substring matching over `intent_sig`, `id`, and `ast_pattern`,
/// optionally filtered by a case-insensitive substring match on `target_silicon`.
pub fn query_idioms(
    query: &str,
    silicon: Option<&str>,
    extra_path: Option<&Path>,
) -> Vec<IdiomEntry> {
    let mut entries = builtin_verified_idioms();
    if let Some(path) = extra_path {
        entries.extend(load_idioms_jsonl(path));
    }

    let q_lower = query.trim().to_lowercase();
    let silicon_lower = silicon
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_lowercase);

    let mut ranked: Vec<(u8, u8, IdiomEntry)> = entries
        .into_iter()
        .filter_map(|entry| {
            if let Some(ref target) = silicon_lower {
                if !entry.target_silicon.to_lowercase().contains(target.as_str()) {
                    return None;
                }
            }
            let score = match_score(&entry, &q_lower)?;
            let tier = tier_rank(&entry.verified_tier);
            Some((score, tier, entry))
        })
        .collect();

    ranked.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)).then(a.2.id.cmp(&b.2.id)));
    ranked.into_iter().map(|(_, _, entry)| entry).collect()
}

/// Append a single `IdiomEntry` as a JSON line to `path`, creating parent directories if needed.
#[allow(dead_code)]
pub fn append_idiom(path: &Path, entry: &IdiomEntry) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
        }
    }
    let line = serde_json::to_string(entry)
        .map_err(|e| format!("failed to serialize idiom entry '{}': {e}", entry.id))?;
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| format!("failed to open {}: {e}", path.display()))?;
    writeln!(file, "{line}").map_err(|e| format!("failed to write {}: {e}", path.display()))
}

fn load_idioms_jsonl(path: &Path) -> Vec<IdiomEntry> {
    let Ok(src) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in src.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(entry) = serde_json::from_str::<IdiomEntry>(trimmed) {
            out.push(entry);
        }
    }
    out
}

fn match_score(entry: &IdiomEntry, q_lower: &str) -> Option<u8> {
    if q_lower.is_empty() {
        return Some(0);
    }
    let id_lower = entry.id.to_lowercase();
    let intent_lower = entry.intent_sig.to_lowercase();
    let ast_lower = entry.ast_pattern.to_lowercase();

    if id_lower == q_lower {
        Some(0)
    } else if id_lower.starts_with(q_lower) {
        Some(1)
    } else if id_lower.contains(q_lower) {
        Some(2)
    } else if intent_lower.contains(q_lower) {
        Some(3)
    } else if ast_lower.contains(q_lower) {
        Some(4)
    } else {
        None
    }
}

fn tier_rank(tier: &str) -> u8 {
    match tier {
        "Tier1SmtProved" => 0,
        "Tier2FuzzSanitized" => 1,
        _ => 2,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_path(stem: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!(
            "aion_idioms_{stem}_{}_{}.jsonl",
            std::process::id(),
            nanos
        ))
    }

    #[test]
    fn builtin_idioms_contain_verified_measurements() {
        let builtins = builtin_verified_idioms();
        assert_eq!(builtins.len(), 7);

        let dot = builtins
            .iter()
            .find(|e| e.id == "vec.dot_f32_avx512")
            .expect("vec.dot_f32_avx512");
        assert_eq!(dot.target_silicon, "znver4-avx512");
        assert_eq!(dot.metric_value, 180.0);
        assert_eq!(dot.unit, "ns");
        assert_eq!(dot.verified_tier, "Tier2FuzzSanitized");
        assert!(dot.intent_sig.contains("N=4096 median-of-9"));

        let crc = builtins
            .iter()
            .find(|e| e.id == "crc32c.byte_tableless")
            .expect("crc32c.byte_tableless");
        assert_eq!(crc.target_silicon, "znver4");
        assert_eq!(crc.metric_value, 550.2);
        assert_eq!(crc.unit, "MB/s");
        assert_eq!(crc.verified_tier, "Tier2FuzzSanitized");

        let lz4 = builtins
            .iter()
            .find(|e| e.id == "lz4.decompress_block_safe")
            .expect("lz4.decompress_block_safe");
        assert_eq!(lz4.target_silicon, "znver4");
        assert_eq!(lz4.metric_value, 1666.1);
        assert_eq!(lz4.unit, "MB/s");
        assert_eq!(lz4.verified_tier, "Tier2FuzzSanitized");

        let lz4_simd = builtins
            .iter()
            .find(|e| e.id == "lz4.decompress_block_simd16")
            .expect("lz4.decompress_block_simd16");
        assert_eq!(lz4_simd.target_silicon, "znver4");
        assert_eq!(lz4_simd.metric_name, "throughput");
        assert_eq!(lz4_simd.metric_value, 12639.9);
        assert_eq!(lz4_simd.unit, "MB/s");
        assert_eq!(lz4_simd.verified_tier, "Tier2FuzzSanitized");
        assert!(lz4_simd.intent_sig.contains("big_clen=338"));

        let inc = builtins
            .iter()
            .find(|e| e.id == "math.safe_inc_bounded")
            .expect("math.safe_inc_bounded");
        assert_eq!(inc.target_silicon, "esbmc-8.9.0");
        assert_eq!(inc.metric_value, 541.0);
        assert_eq!(inc.unit, "ms");
        assert_eq!(inc.verified_tier, "Tier1SmtProved");

        let lz4_v2_json = builtins
            .iter()
            .find(|e| e.id == "lz4.decompress_block_simd_v2_json")
            .expect("lz4.decompress_block_simd_v2_json");
        assert_eq!(lz4_v2_json.target_silicon, "znver4");
        assert_eq!(lz4_v2_json.metric_name, "throughput");
        assert_eq!(lz4_v2_json.metric_value, 2480.5);
        assert_eq!(lz4_v2_json.unit, "MB/s");
        assert_eq!(lz4_v2_json.verified_tier, "Tier2FuzzSanitized");
        assert!(lz4_v2_json.intent_sig.contains("json_text"));

        let iree = builtins
            .iter()
            .find(|e| e.id == "iree.linear_scale_4xf32")
            .expect("iree.linear_scale_4xf32");
        assert_eq!(iree.target_silicon, "llvm-cpu-local-task");
        assert_eq!(iree.metric_name, "latency");
        assert_eq!(iree.metric_value, 27.708);
        assert_eq!(iree.unit, "us");
        assert_eq!(iree.verified_tier, "Tier2FuzzSanitized");
        assert!(iree.intent_sig.contains("VMFB 10501B"));
    }

    #[test]
    fn query_filters_by_silicon_and_ranks_matches() {
        let all_sorted = query_idioms("", None, None);
        assert_eq!(all_sorted.len(), 7);
        assert_eq!(all_sorted[0].id, "math.safe_inc_bounded");

        let avx = query_idioms("VFMA", Some("ZNVER4-AVX512"), None);
        assert_eq!(avx.len(), 1);
        assert_eq!(avx[0].id, "vec.dot_f32_avx512");

        let znver4 = query_idioms("", Some("znver4"), None);
        assert_eq!(znver4.len(), 5);
        assert!(znver4.iter().all(|e| e.target_silicon.contains("znver4")));

        let iree = query_idioms("linear_scale", Some("llvm-cpu-local-task"), None);
        assert_eq!(iree.len(), 1);
        assert_eq!(iree[0].id, "iree.linear_scale_4xf32");

        let no_match = query_idioms("lz4", Some("esbmc-8.9.0"), None);
        assert!(no_match.is_empty());

        let path = unique_temp_path("ranking");
        let intent_only = IdiomEntry {
            id: "alpha.other".to_owned(),
            intent_sig: "contains rankkey in intent".to_owned(),
            ast_pattern: "noop".to_owned(),
            target_silicon: "znver4".to_owned(),
            metric_name: "latency".to_owned(),
            metric_value: 1.0,
            unit: "ns".to_owned(),
            verified_tier: "Tier1SmtProved".to_owned(),
        };
        let ast_only = IdiomEntry {
            id: "beta.other".to_owned(),
            intent_sig: "unrelated".to_owned(),
            ast_pattern: "uses rankkey op".to_owned(),
            target_silicon: "znver4".to_owned(),
            metric_name: "latency".to_owned(),
            metric_value: 2.0,
            unit: "ns".to_owned(),
            verified_tier: "Tier1SmtProved".to_owned(),
        };
        let id_substr = IdiomEntry {
            id: "zzz.rankkey.sub".to_owned(),
            intent_sig: "unrelated".to_owned(),
            ast_pattern: "noop".to_owned(),
            target_silicon: "znver4".to_owned(),
            metric_name: "latency".to_owned(),
            metric_value: 3.0,
            unit: "ns".to_owned(),
            verified_tier: "Tier2FuzzSanitized".to_owned(),
        };
        let id_prefix = IdiomEntry {
            id: "rankkey.prefix".to_owned(),
            intent_sig: "unrelated".to_owned(),
            ast_pattern: "noop".to_owned(),
            target_silicon: "znver4".to_owned(),
            metric_name: "latency".to_owned(),
            metric_value: 4.0,
            unit: "ns".to_owned(),
            verified_tier: "Tier2FuzzSanitized".to_owned(),
        };
        let id_exact = IdiomEntry {
            id: "rankkey".to_owned(),
            intent_sig: "unrelated".to_owned(),
            ast_pattern: "noop".to_owned(),
            target_silicon: "znver4".to_owned(),
            metric_name: "latency".to_owned(),
            metric_value: 5.0,
            unit: "ns".to_owned(),
            verified_tier: "Tier2FuzzSanitized".to_owned(),
        };
        for entry in [&ast_only, &intent_only, &id_substr, &id_prefix, &id_exact] {
            append_idiom(&path, entry).expect("append ranking entry");
        }

        let ranked = query_idioms("rankkey", None, Some(&path));
        let ids: Vec<&str> = ranked.iter().map(|e| e.id.as_str()).collect();
        let _ = fs::remove_file(&path);
        assert_eq!(
            ids,
            vec![
                "rankkey",
                "rankkey.prefix",
                "zzz.rankkey.sub",
                "alpha.other",
                "beta.other"
            ]
        );
    }

    #[test]
    fn append_and_query_jsonl_roundtrip() {
        let path = unique_temp_path("roundtrip");
        let missing = query_idioms("custom.kernel", None, Some(&path));
        assert!(missing.is_empty());

        let custom = IdiomEntry {
            id: "custom.kernel_v1".to_owned(),
            intent_sig: "Custom fused reduction over f32 slice".to_owned(),
            ast_pattern: "simd::vreduce_add<f32,16>(simd::vmul<f32,16>(a,b))".to_owned(),
            target_silicon: "sm120".to_owned(),
            metric_name: "throughput".to_owned(),
            metric_value: 912.5,
            unit: "GB/s".to_owned(),
            verified_tier: "Tier2FuzzSanitized".to_owned(),
        };
        append_idiom(&path, &custom).expect("append custom idiom");

        let mut f = OpenOptions::new()
            .append(true)
            .open(&path)
            .expect("open for malformed line");
        writeln!(f, "{{not valid json").expect("write malformed line");
        drop(f);

        let found = query_idioms("custom.kernel", Some("sm120"), Some(&path));
        let _ = fs::remove_file(&path);
        assert_eq!(found, vec![custom]);
    }
}
