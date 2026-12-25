#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Idempotent Vikunja bootstrapper for Project AION.

Provisions:
  - Project: AION (identifier AION)
  - 7 ordered Kanban buckets
  - Complete label taxonomy (always including mandatory `workflow:aion`)
  - Seed DAG T01..T18 with exact subtask & blocking relations
  - Cached manifest at /workspace/aion/.agents/state/vikunja_manifest.json
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent.parent
sys.path.insert(0, str(SCRIPT_DIR))

from vikunja_client import VikunjaClient, VikunjaError

MANIFEST_PATH = REPO_ROOT / ".agents" / "state" / "vikunja_manifest.json"
PROJECT_TITLE = "AION"
PROJECT_IDENTIFIER = "AION"
PROJECT_DESC = (
    "<p><strong>AION (AI-Owned Native Programming Language)</strong> — "
    "Content-addressed AST graph, shadow rustc ownership, tiered ESBMC+fuzz verification, "
    "whole-path silicon capsules, and zero-tax multi-version cross-DLL C/C++23 interop.</p>"
)

BUCKETS = [
    "Intake / Brainstorm",
    "Research & RFC",
    "Spec Loop (Critic)",
    "Spec Green (Barrier)",
    "Implementing",
    "Verifying / Review",
    "Done",
]

# Label taxonomy with grouped colors
LABELS: list[tuple[str, str]] = [
    # Isolation Gate
    ("workflow:aion", "0f766e"),
    # AI Workflow States
    ("ai:seen", "64748b"),
    ("ai:investigating", "3b82f6"),
    ("ai:proposal", "6366f1"),
    ("ai:converting-to-issue", "8b5cf6"),
    ("ai:ready-for-review", "a855f7"),
    ("ai:implementing", "eab308"),
    ("ai:verifying", "f97316"),
    ("ai:needs-info", "ec4899"),
    ("ai:blocked", "ef4444"),
    ("ai:needs-final-review", "14b8a6"),
    # Pipelines
    ("pipeline:epic", "1d4ed8"),
    ("pipeline:brainstorm", "7c3aed"),
    ("pipeline:research", "0284c7"),
    ("pipeline:rfc", "4338ca"),
    ("pipeline:feature", "059669"),
    ("pipeline:perf", "d97706"),
    ("pipeline:bug", "dc2626"),
    ("pipeline:stability", "b45309"),
    ("pipeline:debt", "57534e"),
    ("pipeline:infra", "475569"),
    ("pipeline:hotfix", "991b1b"),
    ("pipeline:verify", "0d9488"),
    ("pipeline:meta", "be123c"),
    # Spec Barrier
    ("spec:green", "16a34a"),
    # SemVer Governance
    ("semver:major", "b91c1c"),
    ("semver:minor", "2563eb"),
    ("semver:patch", "15803d"),
    # Milestones
    ("milestone:v0.1", "0369a1"),
    ("milestone:v0.2", "0e7490"),
    ("milestone:v0.3", "047857"),
    ("milestone:v0.4", "a16207"),
    ("milestone:v0.5", "7e22ce"),
    ("milestone:v1.0", "be185d"),
    # Platforms
    ("platform:linux", "334155"),
    ("platform:windows", "1e40af"),
    ("platform:macos", "4b5563"),
    ("platform:mobile", "6d28d9"),
    ("platform:ios", "52525b"),
    ("platform:android", "166534"),
    # Domain Areas
    ("area:syntax", "0284c7"),
    ("area:type-system", "2563eb"),
    ("area:effects-caps", "4f46e5"),
    ("area:memory-model", "7c3aed"),
    ("area:proof-verifier", "9333ea"),
    ("area:ir", "c026d3"),
    ("area:codegen", "db2777"),
    ("area:simd-heterogeneous", "e11d48"),
    ("area:ffi-bridge", "ea580c"),
    ("area:runtime", "d97706"),
    ("area:stdlib", "ca8a04"),
    ("area:lsp-tooling", "65a30d"),
    ("area:ai-ergonomics", "16a34a"),
    ("area:security", "991b1b"),
    ("area:benchmarks", "0d9488"),
]


SEED_TASKS: list[dict[str, Any]] = [
    # --- Milestone Epics T01..T06 ---
    {
        "key": "T01",
        "title": "[T01] [Epic] v0.1.0 — Canonical Graph Core, Dual C++23/Rust Emitter & Role-Isolated MCP",
        "bucket": "Intake / Brainstorm",
        "labels": ["workflow:aion", "pipeline:epic", "milestone:v0.1", "semver:minor", "area:ir", "area:codegen", "area:ai-ergonomics"],
        "doc": "docs/ROADMAP.md",
        "html": (
            "<h3>Milestone v0.1.0 Epic</h3>"
            "<p>Deliver canonical `.ain`/`.aic`/`.aim` graph core, 4-way BLAKE3 split hashing, dual C++23/Rust `#line` emitter, `llguidance` grammar, and role-isolated MCP.</p>"
            "<ul><li><strong>Exit Gate:</strong> 10k <code>proptest</code> ASTs match across <code>clang++</code> &amp; <code>rustc</code>; <code>&lt;400</code>-token avg <code>.ain</code> projection; <code>&lt;150ms</code> cached <code>.aim</code> <code>mold</code> re-link.</li>"
            "<li><strong>Canonical Doc:</strong> <code>docs/ROADMAP.md</code></li></ul>"
        ),
        "blocks": ["T02"],
    },
    {
        "key": "T02",
        "title": "[T02] [Epic] v0.2.0 — Shadow rustc Ownership, Tiered ESBMC Proofs & Static Capability Runtime",
        "bucket": "Intake / Brainstorm",
        "labels": ["workflow:aion", "pipeline:epic", "milestone:v0.2", "semver:minor", "area:memory-model", "area:proof-verifier", "area:effects-caps"],
        "doc": "docs/ROADMAP.md",
        "html": (
            "<h3>Milestone v0.2.0 Epic</h3>"
            "<p>Deliver shadow <code>rustc --emit=metadata</code> ownership/aliasing checks, tiered <code>ESBMC</code> + Tier-2 oracle fuzzing, proof-gated <code>[[assume]]</code>, and static capability runtime with <code>--record-tape</code>.</p>"
            "<ul><li><strong>Exit Gate:</strong> 200+ seeded aliasing/overflow/NaN/OOB/effect bugs caught with <code>&lt;=250</code>-token JSON counterexamples; <code>&lt;=300ms</code> median node verification under <code>8GiB</code> <code>prlimit</code>.</li>"
            "<li><strong>Canonical Doc:</strong> <code>docs/ROADMAP.md</code></li></ul>"
        ),
        "blocks": ["T03"],
    },
    {
        "key": "T03",
        "title": "[T03] [Epic] v0.3.0 — Zero-Tax C/C++ Native Bridge, Cross-DLL Multi-Version ABI & Differential Assimilation",
        "bucket": "Intake / Brainstorm",
        "labels": ["workflow:aion", "pipeline:epic", "milestone:v0.3", "semver:minor", "area:ffi-bridge", "area:runtime", "platform:linux", "platform:windows", "platform:macos"],
        "doc": "docs/ROADMAP.md",
        "html": (
            "<h3>Milestone v0.3.0 Epic</h3>"
            "<p>Deliver <code>libclang</code> header ingestion, gate-level discovery of third-party dynamic libraries, Windows/POSIX multi-version &amp; CRT/allocator-isolated cross-DLL ABI (Contract 11), lookahead layouts, FFI guard pages, and differential assimilation.</p>"
            "<ul><li><strong>Exit Gate:</strong> Gate-loaded <code>PROT_READ</code> vtables + multi-version DLL isolation + zero cross-CRT <code>free()</code> UB + FFI guard pages; assimilated <code>lz4</code>/<code>zstd</code>-class module passes 1M differential fuzz runs vs C binary.</li>"
            "<li><strong>Canonical Doc:</strong> <code>docs/ROADMAP.md</code></li></ul>"
        ),
        "blocks": ["T04"],
    },
    {
        "key": "T04",
        "title": "[T04] [Epic] v0.4.0 — Whole-Path Silicon Capsules, Copy-and-Patch, Disk Transcoders & Slang/CUDA sm_120 Variants",
        "bucket": "Intake / Brainstorm",
        "labels": ["workflow:aion", "pipeline:epic", "milestone:v0.4", "semver:minor", "area:simd-heterogeneous", "area:codegen", "area:runtime"],
        "doc": "docs/ROADMAP.md",
        "html": (
            "<h3>Milestone v0.4.0 Epic</h3>"
            "<p>Deliver boot silicon gating, Copy-and-Patch immediate baking, single-pass <code>:storage-layout</code> SIMD transcoders, residency-aware routing, and multi-algorithm CPU/Slang/CUDA <code>sm_120</code> <code>:variants</code>.</p>"
            "<ul><li><strong>Exit Gate:</strong> Differential equivalence across <code>:scalar-oracle</code>, Zen 4 <code>AVX-512</code>, QEMU <code>ARM64 NEON</code>, Slang <code>SPIR-V</code> (<code>spirv-val</code>), and RTX 5090 CUDA <code>sm_120</code> (<code>&lt;=1536MB</code> cap).</li>"
            "<li><strong>Canonical Doc:</strong> <code>docs/ROADMAP.md</code></li></ul>"
        ),
        "blocks": ["T05"],
    },
    {
        "key": "T05",
        "title": "[T05] [Epic] v0.5.0 — IREE Mini-Model Kernels, Evergreen :lang-epoch AutoUpgrade/egglog & Live Stateful Capsule Hot-Swap",
        "bucket": "Intake / Brainstorm",
        "labels": ["workflow:aion", "pipeline:epic", "milestone:v0.5", "semver:minor", "area:ir", "area:runtime", "area:simd-heterogeneous"],
        "doc": "docs/ROADMAP.md",
        "html": (
            "<h3>Milestone v0.5.0 Epic</h3>"
            "<p>Deliver IREE compiled quantized mini-model nodes, load-time <code>:lang-epoch</code> <code>AutoUpgrade</code>, <code>egglog</code> relational modernization, and live stateful capsule hot-swap with epoch-quiescent DLL drain.</p>"
            "<ul><li><strong>Exit Gate:</strong> Zero-corruption live hot-swap across <code>8</code>&rarr;<code>16</code> lane <code>AoSoA</code> migration; Epoch 1 corpus compiles cleanly on Epoch 2.</li>"
            "<li><strong>Canonical Doc:</strong> <code>docs/ROADMAP.md</code></li></ul>"
        ),
        "blocks": ["T06"],
    },
    {
        "key": "T06",
        "title": "[T06] [Epic] v1.0.0 — Production ABI Freeze, 72h Adversarial Fuzz Audit & Head-to-Head Benchmark Suite (vs C++23, Rust, Blood, Rattle)",
        "bucket": "Intake / Brainstorm",
        "labels": ["workflow:aion", "pipeline:epic", "milestone:v1.0", "semver:major", "area:benchmarks", "area:security"],
        "doc": "docs/ROADMAP.md",
        "html": (
            "<h3>Milestone v1.0.0 Epic</h3>"
            "<p>Freeze <code>AionAbiV1</code> wire/capsule ABI, complete 72h adversarial fuzz audit, and publish reproducible benchmarks against C++23, Rust, Blood, and Rattle.</p>"
            "<ul><li><strong>Governance:</strong> <code>semver:major</code> — requires explicit human <code>/approve</code> from <code>kuncarous</code>.</li>"
            "<li><strong>Canonical Doc:</strong> <code>docs/ROADMAP.md</code></li></ul>"
        ),
        "blocks": [],
    },
    # --- Research & Brainstorms T07..T09, T17 ---
    {
        "key": "T07",
        "title": "[T07] Empirical Study: BPE Token Density & llguidance Masking Latency Across Canonical JSONL, CBOR & S-Expr Projections",
        "bucket": "Research & RFC",
        "labels": ["workflow:aion", "pipeline:research", "semver:minor", "milestone:v0.1", "area:ai-ergonomics", "area:syntax"],
        "doc": "docs/research/01_token_density_and_llguidance.md",
        "html": (
            "<h3>Research Study T07</h3>"
            "<p>Benchmark BPE token density and <code>llguidance</code> CFG/JSON-schema masking latency (target <code>&lt;=100&micro;s/token</code>, <code>&lt;400</code> tokens per <code>.ain</code>) across canonical JSONL, CBOR, and S-Expr projections using container <code>/opt/aion-venv</code> <code>llguidance</code>.</p>"
            "<ul><li><strong>Canonical Doc:</strong> <code>docs/research/01_token_density_and_llguidance.md</code></li>"
            "<li><strong>Parent Epic:</strong> T01 | <strong>Blocks:</strong> T10, T14</li></ul>"
        ),
        "parent": "T01",
        "blocks": ["T10", "T14"],
    },
    {
        "key": "T08",
        "title": "[T08] Empirical Study: ESBMC Compositional Contract Latency vs Blood verify & Rattle AnTT on Systems Kernels",
        "bucket": "Research & RFC",
        "labels": ["workflow:aion", "pipeline:research", "semver:minor", "milestone:v0.2", "area:proof-verifier", "area:benchmarks"],
        "doc": "docs/research/02_esbmc_compositional_benchmarks.md",
        "html": (
            "<h3>Research Study T08</h3>"
            "<p>Measure live <code>ESBMC 8.9.0</code> + <code>Z3 5.5.0</code> compositional contract verification latency under <code>prlimit</code> (<code>8 GiB</code>, <code>300ms</code>/node cap) on representative systems kernels (ring buffer, radix partition, SIMD clamp, IEEE-754 finiteness) and compare vs Blood <code>verify</code> and Rattle <code>AnTT</code>.</p>"
            "<ul><li><strong>Canonical Doc:</strong> <code>docs/research/02_esbmc_compositional_benchmarks.md</code></li>"
            "<li><strong>Parent Epic:</strong> T02 | <strong>Blocks:</strong> T12</li></ul>"
        ),
        "parent": "T02",
        "blocks": ["T12"],
    },
    {
        "key": "T09",
        "title": "[T09] Brainstorm: Multi-Algorithm :variants, Copy-and-Patch Stencils & Residency Crossover Calibration on Zen 4 AVX-512 + RTX 5090 sm_120 + ARM64",
        "bucket": "Intake / Brainstorm",
        "labels": ["workflow:aion", "pipeline:brainstorm", "semver:minor", "milestone:v0.4", "area:simd-heterogeneous", "area:runtime"],
        "doc": "docs/brainstorms/01_silicon_variants_and_residency.md",
        "html": (
            "<h3>Architecture Brainstorm T09</h3>"
            "<p>Design multi-algorithm <code>:variants</code> (Zen 4 <code>AVX-512</code>, RTX 5090 CUDA <code>sm_120</code> with <code>1536MB</code> cap, Slang <code>SPIR-V</code>, ARM64 <code>NEON</code>), Copy-and-Patch immediate stencil layout, boot probe calibration, and Roofline + residency crossover thresholds.</p>"
            "<ul><li><strong>Canonical Doc:</strong> <code>docs/brainstorms/01_silicon_variants_and_residency.md</code></li>"
            "<li><strong>Parent Epic:</strong> T04 | <strong>Blocks:</strong> T16</li></ul>"
        ),
        "parent": "T04",
        "blocks": ["T16"],
    },
    # --- Formal RFCs T10..T16 ---
    {
        "key": "T10",
        "title": "[T10] RFC-001: Canonical ~18-Primitive AST, .ain/.aic/.aim Containers & 4-Way Split BLAKE3 Hashing",
        "bucket": "Research & RFC",
        "labels": ["workflow:aion", "pipeline:rfc", "semver:major", "milestone:v0.1", "area:ir", "area:syntax", "area:type-system"],
        "doc": "docs/rfcs/RFC-001_canonical_ast_and_containers.md",
        "html": (
            "<h3>RFC-001 (semver:major — Human /approve Required)</h3>"
            "<p>Specify the exact ~18-primitive AST schema, <code>.ain</code>/<code>.aic</code>/<code>.aim</code> wire framing, RFC 8949 canonical CBOR normalization for 4-way <code>BLAKE3-256</code> hashing (<code>contract_hash</code>, <code>oracle_hash</code>, <code>body_hash</code>, <code>policy_hash</code>), and <code>llguidance</code> CFG grammar.</p>"
            "<ul><li><strong>Canonical Doc:</strong> <code>docs/rfcs/RFC-001_canonical_ast_and_containers.md</code></li>"
            "<li><strong>Parent Epic:</strong> T01 | <strong>Blocks:</strong> T11, T13, T14</li></ul>"
        ),
        "parent": "T01",
        "blocks": ["T11", "T13", "T14", "T19"],
    },
    {
        "key": "T11",
        "title": "[T11] RFC-002: :auto Epoch/Ring-DMA Arenas, Generational Handles, :policy Overrides & rustc Shadow Borrow Semantics",
        "bucket": "Research & RFC",
        "labels": ["workflow:aion", "pipeline:rfc", "semver:major", "milestone:v0.2", "area:memory-model", "area:runtime"],
        "doc": "docs/rfcs/RFC-002_memory_model_and_shadow_borrow.md",
        "html": (
            "<h3>RFC-002 (semver:major — Human /approve Required)</h3>"
            "<p>Specify escape-analyzed <code>:epoch-arena</code>, <code>:ring-dma</code>, <code>:slab-generational</code>, verified <code>:policy</code> escape hatches, and <code>rustc --emit=metadata</code> shadow borrow + <code>Send</code>/<code>Sync</code> soundness mapping.</p>"
            "<ul><li><strong>Canonical Doc:</strong> <code>docs/rfcs/RFC-002_memory_model_and_shadow_borrow.md</code></li>"
            "<li><strong>Parent Epic:</strong> T02 | <strong>Blocks:</strong> T12, T15, T19, T20</li></ul>"
        ),
        "parent": "T02",
        "blocks": ["T12", "T15", "T19", "T20"],
    },
    {
        "key": "T12",
        "title": "[T12] RFC-003: Tiered Verification Calculus (ESBMC 300ms + :scalar-oracle Fuzz Fallback), Static :effects & Proof-Gated [[assume]]",
        "bucket": "Research & RFC",
        "labels": ["workflow:aion", "pipeline:rfc", "semver:major", "milestone:v0.2", "area:proof-verifier", "area:effects-caps"],
        "doc": "docs/rfcs/RFC-003_verification_calculus_and_effects.md",
        "html": (
            "<h3>RFC-003 (semver:major — Human /approve Required)</h3>"
            "<p>Specify Tier-1 <code>:smt-proved</code> (<code>ESBMC</code> under <code>8GiB</code>/<code>300ms</code> <code>prlimit</code>), Tier-2 <code>:fuzz-sanitized</code> (never emitting unproved <code>[[assume]]</code>), closed <code>:effects</code> lattice, capability vtables + <code>--record-tape</code>, and IEEE-754 float determinism.</p>"
            "<ul><li><strong>Canonical Doc:</strong> <code>docs/rfcs/RFC-003_verification_calculus_and_effects.md</code></li>"
            "<li><strong>Parent Epic:</strong> T02 | <strong>Blocks:</strong> T15, T16</li></ul>"
        ),
        "parent": "T02",
        "blocks": ["T15", "T16"],
    },
    {
        "key": "T13",
        "title": "[T13] RFC-004: Dual C++23/Rust Projection, #line Audit Views (--simd=*/--gpu=*) & One-Way Advisory Diff Re-Ingestion",
        "bucket": "Research & RFC",
        "labels": ["workflow:aion", "pipeline:rfc", "semver:major", "milestone:v0.1", "area:codegen", "area:lsp-tooling"],
        "doc": "docs/rfcs/RFC-004_projections_and_advisory_diffs.md",
        "html": (
            "<h3>RFC-004 (semver:major — Human /approve Required)</h3>"
            "<p>Specify deterministic C++23 and Rust <code>#line</code>/<code>@node</code> scalar and explicit SIMD/GPU projections, DWARF/PDB debugger fidelity, and one-way advisory diff capture via <code>ingest_human_diff</code>.</p>"
            "<ul><li><strong>Canonical Doc:</strong> <code>docs/rfcs/RFC-004_projections_and_advisory_diffs.md</code></li>"
            "<li><strong>Parent Epic:</strong> T01 | <strong>Blocks:</strong> T14, T15</li></ul>"
        ),
        "parent": "T01",
        "blocks": ["T14", "T15"],
    },
    {
        "key": "T14",
        "title": "[T14] RFC-005: Role-Separated MCP Protocol (Architect/Specialist/Breaker), Verified Idiom DB & <=250-Token JSON Repair Schema",
        "bucket": "Research & RFC",
        "labels": ["workflow:aion", "pipeline:rfc", "semver:minor", "milestone:v0.1", "area:ai-ergonomics", "area:lsp-tooling"],
        "doc": "docs/rfcs/RFC-005_mcp_roles_and_diagnostics.md",
        "html": (
            "<h3>RFC-005</h3>"
            "<p>Specify cryptographic role-isolated MCP endpoints, semantic graph query tools (zero-grep context slices), Verified Idiom DB schema, and the normalized <code>&lt;=250</code>-token JSON repair diagnostic schema.</p>"
            "<ul><li><strong>Canonical Doc:</strong> <code>docs/rfcs/RFC-005_mcp_roles_and_diagnostics.md</code></li>"
            "<li><strong>Parent Epic:</strong> T01 | <strong>Blocks:</strong> T01</li></ul>"
        ),
        "parent": "T01",
        "blocks": ["T01"],
    },
    {
        "key": "T15",
        "title": "[T15] RFC-006: Zero-Tax C/C++23 Bridging, Gate-Level DLL Discovery, Multi-Version Windows/POSIX Cross-DLL ABI & Assimilation",
        "bucket": "Research & RFC",
        "labels": ["workflow:aion", "pipeline:rfc", "semver:major", "milestone:v0.3", "area:ffi-bridge", "area:security", "platform:linux", "platform:windows", "platform:macos"],
        "doc": "docs/rfcs/RFC-006_cpp_bridge_and_assimilation.md",
        "html": (
            "<h3>RFC-006 (semver:major — Human /approve Required)</h3>"
            "<p>Specify <code>libclang</code> ingestion, startup gate-level third-party dynamic library discovery with optimized path selection, strict <code>AionAbiV1</code> <code>#[repr(C)]</code> cross-DLL wire ABI, Windows multi-version/CRT/allocator isolation (<code>LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR</code>, <code>RTLD_LOCAL</code>, <code>AionDropFn</code>, <code>noexcept</code> SEH/EH trampolines, <code>MXCSR</code> hygiene, epoch-quiescent unload), lookahead layouts, FFI guard pages, and 1M-run differential assimilation.</p>"
            "<ul><li><strong>Canonical Doc:</strong> <code>docs/rfcs/RFC-006_cpp_bridge_and_assimilation.md</code></li>"
            "<li><strong>Parent Epic:</strong> T03 | <strong>Blocks:</strong> T03</li></ul>"
        ),
        "parent": "T03",
        "blocks": ["T03"],
    },
    {
        "key": "T16",
        "title": "[T16] RFC-007: Boot Silicon Gate, Copy-and-Patch Immediates, :storage-layout SIMD Transcoders & Slang/CUDA sm_120 Capsules",
        "bucket": "Research & RFC",
        "labels": ["workflow:aion", "pipeline:rfc", "semver:major", "milestone:v0.4", "area:simd-heterogeneous", "area:codegen", "area:runtime"],
        "doc": "docs/rfcs/RFC-007_silicon_capsules_and_heterogeneous_routing.md",
        "html": (
            "<h3>RFC-007 (semver:major — Human /approve Required)</h3>"
            "<p>Specify boot silicon+DLL gate probing, page-segregated fat-static vs per-ISA dylibs, <code>aion_capsule_handshake_v1</code>, Copy-and-Patch stencil baking, single-pass <code>:storage-layout</code> SIMD transcoders, Roofline + residency routing, and Slang/CUDA <code>sm_120</code> compilation.</p>"
            "<ul><li><strong>Canonical Doc:</strong> <code>docs/rfcs/RFC-007_silicon_capsules_and_heterogeneous_routing.md</code></li>"
            "<li><strong>Parent Epic:</strong> T04 | <strong>Blocks:</strong> T04, T17</li></ul>"
        ),
        "parent": "T04",
        "blocks": ["T04", "T17"],
    },
    {
        "key": "T17",
        "title": "[T17] Brainstorm: Evergreen :lang-epoch AutoUpgrade, egglog Relational Modernization, IREE Mini-Models & Live Stateful Hot-Swap",
        "bucket": "Intake / Brainstorm",
        "labels": ["workflow:aion", "pipeline:brainstorm", "semver:minor", "milestone:v0.5", "area:ir", "area:runtime"],
        "doc": "docs/brainstorms/02_evergreen_epochs_iree_hotswap.md",
        "html": (
            "<h3>Architecture Brainstorm T17</h3>"
            "<p>Design deterministic <code>:lang-epoch</code> <code>AutoUpgrade</code>, <code>egglog</code> equality-saturation modernization gated by <code>ESBMC</code> + benchmarks, IREE quantized mini-model <code>MiniModelNode</code> packaging, and tick-boundary live hot-swap with synthesized <code>AoSoA</code> migrators and epoch-quiescent DLL drain.</p>"
            "<ul><li><strong>Canonical Doc:</strong> <code>docs/brainstorms/02_evergreen_epochs_iree_hotswap.md</code></li>"
            "<li><strong>Parent Epic:</strong> T05 | <strong>Blocks:</strong> T05</li></ul>"
        ),
        "parent": "T05",
        "blocks": ["T05"],
    },
    # --- Infra Spec T18 ---
    {
        "key": "T18",
        "title": "[T18] Infra Spec: Container Conformance Wave Runner (prlimit, mold, qemu-aarch64, RTX 5090 1536MB Cap & Dual-Compiler proptest Gate)",
        "bucket": "Research & RFC",
        "labels": ["workflow:aion", "pipeline:infra", "semver:minor", "milestone:v0.1", "area:security", "area:benchmarks"],
        "doc": "docs/specs/INFRA-001_wave_conformance_runner.md",
        "html": (
            "<h3>Infra Spec T18</h3>"
            "<p>Specify the coordinated wave conformance runner in <code>/opt/aion-build</code>: <code>sccache</code> Cargo builds, dual-compiler <code>proptest</code> (<code>clang++ 23</code> vs <code>rustc</code>), <code>ASan</code>/<code>UBSan</code>/<code>TSan</code>/<code>libFuzzer</code>, <code>ESBMC</code> <code>prlimit</code> isolation, <code>mold</code> link budget, <code>llvm-mca -mcpu=znver4</code>, <code>qemu-aarch64</code>, <code>spirv-val</code>, and RTX 5090 <code>sm_120</code> <code>1536MB</code> cap.</p>"
            "<ul><li><strong>Canonical Doc:</strong> <code>docs/specs/INFRA-001_wave_conformance_runner.md</code></li>"
            "<li><strong>Parent Epic:</strong> T01 | <strong>Blocks:</strong> T01</li></ul>"
        ),
        "parent": "T01",
        "blocks": ["T01"],
    },
    # --- Expanded Core Architecture RFCs T19..T20 ---
    {
        "key": "T19",
        "title": "[T19] RFC-008: Gate-Level Dynamic Library Discovery, Cross-DLL AionAbiV1 Wire Contract & Windows/POSIX Multi-Version/CRT Isolation",
        "bucket": "Research & RFC",
        "labels": ["workflow:aion", "pipeline:rfc", "semver:major", "milestone:v0.3", "area:ffi-bridge", "area:runtime", "area:security", "platform:windows", "platform:linux", "platform:macos"],
        "doc": "docs/rfcs/RFC-008_dynamic_lib_gate_and_cross_dll_abi.md",
        "html": (
            "<h3>RFC-008 (semver:major — Human /approve Required)</h3>"
            "<p>Specify startup gate-level discovery of third-party dynamic libraries (ordered optimal-path capability manifests), strict <code>#[repr(C)]</code> <code>AionAbiV1</code> inter-capsule wire protocol (<code>aion_capsule_handshake_v1</code>), Windows SxS / <code>LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR</code> and POSIX <code>RTLD_LOCAL</code>/<code>dlmopen</code> side-by-side multi-version isolation, zero cross-CRT <code>free()</code> UB via caller-arena + <code>AionDropFn</code>, <code>noexcept</code> SEH/C++ EH trampolines, <code>MXCSR</code>/<code>VZEROUPPER</code> hygiene, and epoch-quiescent safe <code>FreeLibrary</code>/<code>dlclose</code>.</p>"
            "<ul><li><strong>Canonical Doc:</strong> <code>docs/rfcs/RFC-008_dynamic_lib_gate_and_cross_dll_abi.md</code></li>"
            "<li><strong>Parent Epic:</strong> T03 | <strong>Blocks:</strong> T15, T16</li></ul>"
        ),
        "parent": "T03",
        "blocks": ["T15", "T16"],
    },
    {
        "key": "T20",
        "title": "[T20] RFC-009: Deterministic Structured Concurrency, hwloc CCD Work-Stealing Fibers & Send/Sync Shadow Verification",
        "bucket": "Research & RFC",
        "labels": ["workflow:aion", "pipeline:rfc", "semver:major", "milestone:v0.2", "area:memory-model", "area:runtime", "area:proof-verifier"],
        "doc": "docs/rfcs/RFC-009_structured_concurrency_and_ccd_fibers.md",
        "html": (
            "<h3>RFC-009 (semver:major — Human /approve Required)</h3>"
            "<p>Specify static Task DAG extraction from <code>.aim</code> slices, lock-free <code>hwloc</code> L3-CCD-pinned work-stealing fibers, <code>Send</code>/<code>Sync</code> shadow checking in <code>rustc</code>, <code>64B</code>/<code>128B</code> destructive-interference padding, C++23 atomic memory-ordering lowering, and deterministic schedule fuzzing / <code>TSan</code> verification.</p>"
            "<ul><li><strong>Canonical Doc:</strong> <code>docs/rfcs/RFC-009_structured_concurrency_and_ccd_fibers.md</code></li>"
            "<li><strong>Parent Epic:</strong> T02 | <strong>Blocks:</strong> T16, T02</li></ul>"
        ),
        "parent": "T02",
        "blocks": ["T16", "T02"],
    },
]


def atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=".tmp_", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, sort_keys=True)
            fh.write("\n")
        os.replace(tmp_name, path)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


def ensure_project(client: VikunjaClient) -> tuple[int, int]:
    projects = client.list_projects()
    project = next((p for p in projects if p.get("title") == PROJECT_TITLE), None)
    if project is None:
        project = client.create_project(PROJECT_TITLE, PROJECT_IDENTIFIER, PROJECT_DESC)
    project_id = int(project["id"])
    views = client.get_project_views(project_id)
    kanban = next((v for v in views if v.get("view_kind") == "kanban"), None)
    if kanban is None:
        raise RuntimeError(f"Kanban view not found on project {project_id}")
    return project_id, int(kanban["id"])


def ensure_buckets(client: VikunjaClient, project_id: int, view_id: int) -> dict[str, int]:
    existing = client.list_buckets(project_id, view_id)
    by_title: dict[str, dict[str, Any]] = {b["title"]: b for b in existing}
    desired_set = set(BUCKETS)

    # Identify default/extra buckets that have zero tasks so we can clean them up cleanly
    extras = [b for b in existing if b["title"] not in desired_set]
    bucket_ids: dict[str, int] = {}

    for idx, title in enumerate(BUCKETS):
        pos = float((idx + 1) * 1000)
        if title in by_title:
            b = by_title[title]
            bid = int(b["id"])
            if float(b.get("position", 0)) != pos:
                client.update_bucket(project_id, view_id, bid, title, pos)
            bucket_ids[title] = bid
        else:
            created = client.create_bucket(project_id, view_id, title, pos)
            bucket_ids[title] = int(created["id"])

    # Remove empty Vikunja default buckets ("To-Do", "Doing") if unused
    for extra in extras:
        if not extra.get("tasks"):
            try:
                client.delete_bucket(project_id, view_id, int(extra["id"]))
            except VikunjaError:
                pass

    return bucket_ids


def ensure_labels(client: VikunjaClient) -> dict[str, int]:
    existing = client.list_labels()
    by_title = {lbl["title"]: int(lbl["id"]) for lbl in existing}
    for title, color in LABELS:
        if title not in by_title:
            created = client.create_label(title, color)
            by_title[title] = int(created["id"])
    return by_title


def ensure_seed_tasks(
    client: VikunjaClient,
    project_id: int,
    view_id: int,
    bucket_ids: dict[str, int],
    label_ids: dict[str, int],
) -> dict[str, int]:
    existing_tasks = client.list_project_tasks(project_id)
    by_key: dict[str, dict[str, Any]] = {}
    for t in existing_tasks:
        title = t.get("title", "")
        if title.startswith("[T") and "]" in title:
            k = title[1 : title.index("]")]
            by_key[k] = t

    key_to_id: dict[str, int] = {}
    for spec in SEED_TASKS:
        key = spec["key"]
        target_bucket = bucket_ids[spec["bucket"]]
        if key in by_key:
            task = by_key[key]
            tid = int(task["id"])
        else:
            task = client.create_task(
                project_id=project_id,
                title=spec["title"],
                description=spec["html"],
                bucket_id=target_bucket,
                priority=4 if "pipeline:epic" in spec["labels"] else 3,
            )
            tid = int(task["id"])
            # Ensure bucket placement in kanban view
            try:
                client.move_task_to_bucket(project_id, view_id, tid, target_bucket)
            except VikunjaError:
                pass
        key_to_id[key] = tid

        # Idempotently attach all required labels
        full_task = client.get_task(tid)
        existing_lbl_ids = {int(l["id"]) for l in (full_task.get("labels") or [])}
        for lbl_title in spec["labels"]:
            lid = label_ids[lbl_title]
            if lid not in existing_lbl_ids:
                client.add_label_to_task(tid, lid)

    # Idempotently establish subtask & blocking relations
    for spec in SEED_TASKS:
        tid = key_to_id[spec["key"]]
        full_task = client.get_task(tid)
        rels = full_task.get("related_tasks") or {}

        # Parent -> subtask link
        parent_key = spec.get("parent")
        if parent_key:
            parent_id = key_to_id[parent_key]
            existing_parents = {int(r["id"]) for r in (rels.get("parenttask") or [])}
            if parent_id not in existing_parents:
                try:
                    client.add_relation(parent_id, tid, "subtask")
                except VikunjaError:
                    pass

        # Blocking links (tid blocks target)
        existing_blocking = {int(r["id"]) for r in (rels.get("blocking") or [])}
        for target_key in spec.get("blocks", []):
            target_id = key_to_id[target_key]
            if target_id not in existing_blocking:
                try:
                    client.add_relation(tid, target_id, "blocking")
                except VikunjaError:
                    pass

    return key_to_id


def main() -> int:
    client = VikunjaClient()
    project_id, kanban_view_id = ensure_project(client)
    bucket_ids = ensure_buckets(client, project_id, kanban_view_id)
    label_ids = ensure_labels(client)
    seed_ids = ensure_seed_tasks(client, project_id, kanban_view_id, bucket_ids, label_ids)

    # Verify one relation direction explicitly (T07 blocks T10 => T10.related_tasks.blocked has T07)
    t10_full = client.get_task(seed_ids["T10"])
    t10_blocked_ids = [int(x["id"]) for x in (t10_full.get("related_tasks") or {}).get("blocked", [])]
    relation_verified = seed_ids["T07"] in t10_blocked_ids

    manifest = {
        "schema_version": 1,
        "api_base": client.api_base,
        "public_base": client.public_base,
        "project_id": project_id,
        "project_title": PROJECT_TITLE,
        "kanban_view_id": kanban_view_id,
        "isolation_label": "workflow:aion",
        "isolation_label_id": label_ids["workflow:aion"],
        "buckets": bucket_ids,
        "labels": label_ids,
        "seed_tasks": {
            spec["key"]: {
                "task_id": seed_ids[spec["key"]],
                "title": spec["title"],
                "doc": spec["doc"],
                "parent": spec.get("parent"),
                "blocks": spec.get("blocks", []),
            }
            for spec in SEED_TASKS
        },
        "relation_direction_verified": relation_verified,
    }
    atomic_write_json(MANIFEST_PATH, manifest)

    print(
        json.dumps(
            {
                "project_id": project_id,
                "kanban_view_id": kanban_view_id,
                "buckets_count": len(bucket_ids),
                "labels_count": len(label_ids),
                "seed_tasks_count": len(seed_ids),
                "relation_direction_verified": relation_verified,
                "seed_ids": seed_ids,
                "manifest": str(MANIFEST_PATH),
            },
            indent=2,
        )
    )
    return 0 if relation_verified else 2


if __name__ == "__main__":
    raise SystemExit(main())
