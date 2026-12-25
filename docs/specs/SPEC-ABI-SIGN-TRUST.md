# SPEC-ABI-SIGN-TRUST: Detached Signature, PKI Pinning & Revocation Policy

**Status:** Phase-A Specification (`#43` / `Task #43`, `pipeline:spec`, `semver:minor`, `milestone:v0.3`)
**Target Crates:** `crates/aion-runtime`, `crates/aion-ir`, `crates/aion-verify`, `crates/aion-mcp`, `tools/aion-trust-refresh`.
**Contracts:** Companion trust & revocation spec for **Contract 11** (`RFC-008` §2.2/§8 spawned card); enforces **Contracts 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11** and `RFC-011` (`C1t_cc`, `B2-obj` MCP `json_schema`, `Tuple-CBOR` `.aib`, `ByteLit`, hybrid explicit `return`/`?`, `for_lanes` control-flow ban).
**Upstream / Siblings:** `RFC-008` (`AionAbiV1`, `0xFC`, `SafeRelPath`, `<=2ms` boot gate), `RFC-011`, `RFC-014` (§7.5), `SPEC-001` §10, `SPEC-002` §6, `SPEC-EFFECT-CAP-TAPE` (`#41`, `.ect`), `INFRA-002` (`#42`, native Windows/macOS CI).
**Verifiers:** `/tmp/verify_sign_trust_abi.cpp`, `/tmp/verify_sign_trust_esbmc.c`, `/tmp/verify_sign_trust_shadow.rs`, `/tmp/verify_sign_trust_py.py`.

---

## 1. Purpose, Scope, Offline Boot Law & Non-Goals

`SPEC-ABI-SIGN-TRUST` defines the normative **detached signature envelope (`.asig`)**, **pinned PKI trust bundle (`.atb`)**, **offline revocation snapshot (`.arl`)**, **Linux ELF `dm-verity` policy**, and **epoch-linked key-rotation chain (`AionKeyRotationV1`)** consumed by the `RFC-008` startup gate before any third-party library or AION capsule binds into a `PROT_READ` / `PAGE_READONLY` `ExternVTable`.

1. **Zero Network I/O on the `<= 2ms` Boot Gate:** Boot verification is strictly offline against sealed `.atb` and `.arl` files opened via `SafeRelPath`. CRL/OCSP network fetches execute solely inside the out-of-band `aion-trust-refresh` tool routed through Contract 5 `AionCapCtxV1` (`io.net`, `io.fs`, `clock.read` — recordable to `.ect` `#41` for deterministic replay).
2. **Disjoint `BLAKE3-256` Domain Tags (`0xE4..0xE7`):** Disjoint from `0xA1..0xA4` (split AST), `0xB1..0xB5` (receipts/`AutoUpgrade`), `0xC0..0xC4` (stencils), `0xD0..0xD3` (projections/`SPEC-DIFF-LIFT`), `0xE0..0xE3` (`.art`), `0xF0..0xF2` (`.afr`), `0xF4..0xF6` (`RFC-005`), `0xF7` (`RFC-009`), `0xF8..0xFB` (`.ect`), `0xFC` (`RFC-008`), and `0xFD` (`SPEC-IDIOM-DB-SCHEMA`). Zero `CRC32` appears anywhere in trust artifacts (Contract 1).
3. **Minimal TCB & Contract 11 Isolation:** Pure-Rust / plain-C `Ed25519` + `SHA-256` + `BLAKE3-256` + strict DER parser is mandatory baseline. Any optional OS/vendor crypto library (e.g., X.509/Authenticode) loads strictly via `RFC-008` §4.1 (`RTLD_LOCAL|RTLD_NOW` / `LOAD_LIBRARY_SEARCH_*`), zero C++ STL/RTTI/exceptions, and zero cross-CRT heap frees.
4. **Non-Goals:** `AionAbiV1` structs / `dlmopen` / `ExternVTable` layout (`RFC-008`), native Windows/macOS CI runners (`INFRA-002` `#42`), PKCS#11 HSM interactive drivers, TLS client authentication, and CA issuance tooling.

```mermaid
flowchart LR
    FD["Open Verified FD\nopenat2 / CreateFileW\n<=64 MiB, st_nlink==1"] --> H["Stream SHA-256\nover Open FD"]
    H --> SIG[".asig (256 B) 0xE5\nor OS Authenticode/Mach-O"]
    SIG --> PIN["O(log N) Pin Lookup\n.atb (0xE4) PROT_READ"]
    PIN --> REV["O(log N) Revocation Check\n.arl (0xE6) anti-rollback"]
    REV --> ROT["Key Epoch & 0xE7\nRotation Chain Gate"]
    ROT --> VT["Bind VerifiedLib<'lib>\n-> ExternVTable RO"]
```

---

## 2. Exact `#[repr(C)]` Binary Wire Formats (Little-Endian, Zero Padding)

All wire structures are unsigned little-endian, `std::is_standard_layout_v`, `std::is_trivially_copyable_v`, with zero implicit padding and exact `0x0001_0000` (`AionAbiV1`, `SPEC-001` §10) versioning. All `reserved*` fields and undefined flag bits MUST be `0` on write and rejected on read (`SIGN_BAD_FORMAT`).

### 2.1 `.asig` Detached Signature Envelope (`AionDetachedSigV1`, `256 B`, `align(64)`)

| Off | Size | Field | Type | Normative Validation Rule |
| :---: | :---: | :--- | :--- | :--- |
| `0` | `8` | `magic` | `[u8; 8]` | Exact ASCII `"AIONSIG1"` |
| `8` | `4` | `fmt_version` | `u32` | Exact `0x0001_0000` |
| `12` | `4` | `abi_version` | `u32` | Exact `0x0001_0000` (`AionAbiV1`) |
| `16` | `4` | `key_epoch` | `u32` | `>= 1` and `>= bundle.min_key_epoch` (else `SIGN_KEY_EPOCH_EXPIRED`) |
| `20` | `4` | `sig_alg` | `u32` | Closed `.asig` enum: `1=ED25519_PURE` (baseline), `2=ECDSA_P256_SHA256` (low-`S` `r\|\|s`); else reject |
| `24` | `4` | `target_kind` | `u32` | `1=LINUX_ELF_SO`, `2=WIN_PE_DLL`, `3=MACHO_DYLIB`, `4=AIM_MANIFEST`, `5=AIB_CACHE` |
| `28` | `4` | `sig_flags` | `u32` | `b0=HAS_DM_VERITY_ROOT`, `b1=PINNED_LEAF_ONLY`, `b2=ALLOW_DEV_PROFILE`, `b3=BIND_ABI_0XFC`, `4..31=0` |
| `32` | `8` | `target_size_bytes` | `u64` | Exact open-fd size; `0 < sz <= 64 MiB` (`<= 1 MiB` for `AIM_MANIFEST`) |
| `40` | `8` | `issued_unix_s` | `u64` | UTC epoch s; `issued <= expires` and `now + max_skew_s >= issued` |
| `48` | `8` | `expires_unix_s` | `u64` | `expires - issued <= 31,622,400` (`366 d` release cap); `now <= expires + max_skew_s` |
| `56` | `8` | `reserved0` | `u64` | MUST be `0` |
| `64` | `32` | `key_id_b3` | `[u8; 32]` | `BLAKE3-256(0xE4 \|\| 0x01 \|\| u32_le(sig_alg) \|\| spki_der)` |
| `96` | `32` | `target_sha256` | `[u8; 32]` | Streaming `SHA-256` over the open target fd/handle (`ct_eq_32`) |
| `128` | `32` | `abi_fingerprint` | `[u8; 32]` | `RFC-008` §3.4 `0xFC` digest iff `b3==1`; else `0^32` |
| `160` | `32` | `dm_verity_root` | `[u8; 32]` | SHA-256 verity root hash iff `b0==1`; else `0^32` |
| `192` | `64` | `signature` | `[u8; 64]` | Raw 64 B `Ed25519` or low-`S` P-256 `(r\|\|s)` over `BLAKE3-256(0xE5 \|\| sig[0..192])` |

### 2.2 `.atb` Trust Bundle (`AionTrustHdrV1` `128 B` + `AionPinEntryV1` `128 B`)

The `.atb` file is `[AionTrustHdrV1: 128 B] [AionPinEntryV1: pin_count * 128 B] [AionKeyRotationV1: rotation_count * 256 B]`, mapped into OS-page-aligned memory and sealed **`PROT_READ` / `PAGE_READONLY`** before boot discovery (`max = 49,280 B <= 1 MiB`). `pin_entries[]` MUST be sorted strictly ascending by unique `key_id_b3` (enabling `O(log N)` binary search).

| Struct (`size`/`align`) | Exact Field Layout (`off: size type name`) | Key Invariants |
| :--- | :--- | :--- |
| `AionTrustHdrV1` (`128`/`64`) | `0:8 magic`; `8:4 fmt_ver`; `12:4 abi_ver`; `16:4 bundle_epoch`; `20:4 min_key_epoch`; `24:4 pin_count`; `28:4 rotation_count`; `32:4 bundle_flags`; `36:4 max_skew_s`; `40:8 created_unix_s`; `48:48 reserved`; `96:32 bundle_blake3` | `magic="AIONTRB1"`; `pin_count<=256`; `rotation_count<=64`; `bundle_flags`: `b0=REQUIRE_SIGNED_ALL`, `b1=REQUIRE_OFFLINE_REV_CACHE`, `b2=ALLOW_DEV_KEYS`, `b3=ENFORCE_DM_VERITY`, `4..31=0`; `max_skew_s<=300`; `reserved==0`; `bundle_blake3` = `BLAKE3-256(0xE4 \|\| 0x03 \|\| pins_root_b3 \|\| rotations_le)` |
| `AionPinEntryV1` (`128`/`64`) | `0:32 key_id_b3`; `32:32 spki_sha256`; `64:4 key_epoch`; `68:4 sig_alg`; `72:4 pin_role`; `76:4 pin_flags`; `80:8 not_before_s`; `88:8 not_after_s`; `96:32 pub_key_bytes` | `sig_alg`: `1=ED25519`, `2=P256`, `3=OS_RSA_MIN3072` (OS verifier only; rejected in `.asig` and `AionKeyRotationV1`); `pin_role`: `1=ROOT_CA`, `2=INTERMEDIATE`, `3=LEAF_SIGNER`, `4=REV_SIGNER`; `pin_flags`: `b0=ACTIVE`, `b1=RETIRED`, `b2=OS_ANCHOR_REQ`, `b3=REVOKED_HARD`, `4..31=0`; `pub_key_bytes` raw iff `sig_alg==1`, else `0^32` |

*(Non-circular hash order: (1) `pins_root_b3 = BLAKE3-256(0xE4 \|\| 0x02 \|\| hdr[0..96] \|\| pins_le)`; (2) chain & sign `rotations[]` sorted strictly ascending by `old_key_epoch` with `prev_0 = pins_root_b3`; (3) `bundle_blake3 = BLAKE3-256(0xE4 \|\| 0x03 \|\| pins_root_b3 \|\| rotations_le)`. For `sig_alg==2`, P-256 `spki_der` lives in `.aib` `"Sg"` field 10 — or `"Sp"` records for non-`.asig` pins — and verifiers MUST check `SHA-256(spki_der) == pin.spki_sha256` and `BLAKE3-256(0xE4 \|\| 0x01 \|\| u32_le(2) \|\| spki_der) == pin.key_id_b3`.)*

### 2.3 `.arl` Offline Revocation Snapshot (`AionRevHdrV1` `192 B` + `AionRevEntryV1` `48 B`)

The `.arl` file is `[AionRevHdrV1: 192 B] [AionRevEntryV1: entry_count * 48 B]`, with entries sorted strictly ascending by `(entry_kind, target_digest)` (unique). `signer_key_id_b3` MUST resolve in `.atb` to an active, non-revoked `pin_role == REV_SIGNER` (`4`).

| Struct (`size`/`align`) | Exact Field Layout (`off: size type name`) | Key Invariants |
| :--- | :--- | :--- |
| `AionRevHdrV1` (`192`/`64`) | `0:8 magic`; `8:4 fmt_ver`; `12:4 abi_ver`; `16:4 entry_count`; `20:4 rev_flags`; `24:8 snapshot_seq`; `32:8 issued_unix_s`; `40:8 next_update_s`; `48:8 reserved0`; `56:8 reserved1`; `64:32 signer_key_id_b3`; `96:32 snapshot_b3`; `128:64 signature` | `magic="AIONREV1"`; `entry_count<=65536`; `rev_flags`: `b0=HAS_CRL`, `b1=HAS_OCSP_STAPLES`, `b2=FAIL_CLOSED_STALE`, `3..31=0`; `snapshot_seq >= 1` monotonic; `next_update_s - issued_unix_s <= 2,592,000` (`30 d` airgap max; `7 d` default) |
| `AionRevEntryV1` (`48`/`16`) | `0:32 target_digest`; `32:8 revoked_at_s`; `40:4 entry_kind`; `44:4 reason_code` | `entry_kind`: `1=KEY_ID_B3`, `2=SPKI_SHA256`, `3=BINARY_SHA256`, `4=OCSP_CERT_STATUS_REVOKED`; `reason_code`: `0=UNSPECIFIED`, `1=KEY_COMPROMISE`, `2=CA_COMPROMISE`, `3=SUPERSEDED`, `4=MALWARE_BLOCKLIST` |

### 2.4 Key-Rotation Record (`AionKeyRotationV1`, `256 B`, `align(64)`)

| Off | Size | Field | Type | Normative Validation Rule |
| :---: | :---: | :--- | :--- | :--- |
| `0` | `8` | `magic` | `[u8; 8]` | Exact ASCII `"AIONROT1"` |
| `8` | `4` | `fmt_version` | `u32` | Exact `0x0001_0000` |
| `12` | `4` | `old_key_epoch` | `u32` | `>= 1` and `< UINT32_MAX`; strictly ascending across `rotations[]` |
| `16` | `4` | `new_key_epoch` | `u32` | Exact `old_key_epoch + 1` (overflow-checked) |
| `20` | `4` | `rot_flags` | `u32` | `b0=EMERGENCY_REVOKE_OLD`, `b1=GRACE_OVERLAP`, `2..31=0`; `b0 && b1` forbidden |
| `24` | `8` | `issued_unix_s` | `u64` | UTC epoch s; `issued_unix_s <= bundle.created_unix_s + max_skew_s` (overflow-checked) |
| `32` | `8` | `grace_ends_unix_s` | `u64` | `0` iff `b0==1` or `b1==0`; if `b1==1`, `issued_unix_s <= grace_ends <= issued_unix_s + 2,592,000` (`30 d`) |
| `40` | `24` | `reserved0` | `[u8; 24]` | MUST be `0` |
| `64` | `32` | `old_key_id_b3` | `[u8; 32]` | MUST differ from `new_key_id_b3`; pinned in `.atb` with `key_epoch == old_key_epoch` |
| `96` | `32` | `new_key_id_b3` | `[u8; 32]` | Pinned in `.atb` with `key_epoch == new_key_epoch` |
| `128` | `32` | `signer_key_id_b3` | `[u8; 32]` | MUST resolve in `.atb` to non-revoked pin with `sig_alg ∈ {1, 2}` (`3=OS_RSA_MIN3072` rejected): `ct_eq_32(signer, old_key)` if `b0==0`; single active `pin_role==ROOT_CA` (`1`) if `b0==1` |
| `160` | `32` | `rot_chain_b3` | `[u8; 32]` | `BLAKE3-256(0xE7 \|\| prev_rot_b3 \|\| rot[0..160])` (`prev_0 = pins_root_b3`, `prev_i = rot[i-1].rot_chain_b3`) |
| `192` | `64` | `signer_sig` | `[u8; 64]` | Raw 64 B `Ed25519` or low-`S` P-256 `(r\|\|s)` over `rot_chain_b3` by `signer_key_id_b3` *(v1 `EMERGENCY_REVOKE_OLD` is a single pinned Ed25519/P-256 `ROOT_CA` sig; multi-sig quorum stays offline at CA issuance)* |

---

## 3. `BLAKE3-256` Domain Tags (`0xE4..0xE7`), `.aib` Sidecar & `RFC-011` Harmony

| Tag | Artifact / Field | Exact Canonical Preimage (Raw Little-Endian Bytes) |
| :---: | :--- | :--- |
| **`0xE4`** | `key_id_b3` / `pins_root_b3` / `bundle_blake3` | `0xE4 \|\| 0x01 \|\| u32_le(sig_alg) \|\| spki_der` (pin ID); `0xE4 \|\| 0x02 \|\| hdr[0..96] \|\| pins_le` (`pins_root_b3`); `0xE4 \|\| 0x03 \|\| pins_root_b3[32] \|\| rotations_le` (`bundle_blake3`, computed after `0xE7` chain/signing) |
| **`0xE5`** | `AionDetachedSigV1` msg digest | `0xE5 \|\| sig[0..192]` (signed by `Ed25519` or low-`S` `ECDSA-P256`) |
| **`0xE6`** | `AionRevHdrV1.snapshot_b3` | `0xE6 \|\| hdr[0..96] \|\| rev_entries_le` |
| **`0xE7`** | `AionKeyRotationV1.rot_chain_b3` | `0xE7 \|\| prev_rot_b3[32] \|\| rot[0..160]` (`prev_0 = pins_root_b3`; `prev_i = rot[i-1].rot_chain_b3`) |

- **`RFC-011` Codec Harmony:** Canonical `.aion` (`C1t_cc`) NEVER embeds raw `.asig`/`.atb`/`.arl`/DER bytes. `.aim` references policy/digests via `SafeRelPath` (`RFC-008` §2.1). Companion `.aib` trust/SPKI sidecars use RFC 8949 deterministic **`Tuple-CBOR`** (`canonical=True`, native `bstr`, tags **`"Sg"`** and **`"Sp"`** — disjoint from `"Ab"`, `"As"`, `"Br"`, `"Cd"`, `"Co"`, `"Ec"`, `"Fl"`, `"Fr"`, `"Ft"`, `"Gs"`, `"Mg"`, `"Nt"`, `"Ro"`, `"Rt"`, `"Tp"`, `"Ur"`, `"Wh"`):
  - **`"Sg"` (11 elements):** `["Sg", fmt_ver, key_epoch, sig_alg, key_id_b3, target_sha256, abi_fp, bundle_b3, snap_b3, rot_b3, spki_der]` (`spki_der` is empty `h''` when `sig_alg==1`, or strict DER `SubjectPublicKeyInfo` `<= 256 B` when `sig_alg==2`).
  - **`"Sp"` (6 elements, non-`.asig` P-256 pins e.g. `ROOT_CA`/`REV_SIGNER`):** `["Sp", fmt_ver, sig_alg, spki_sha256, key_id_b3, spki_der]` (`sig_alg==2`, `spki_der <= 256 B`, sorted ascending by `spki_sha256`).
  - **Mandatory P-256 SPKI Check:** For every `sig_alg==2` key loaded from `"Sg"` or `"Sp"`, verifiers reject empty/malformed DER (`SIGN_BAD_FORMAT`), enforce low-`S` `(r||s)` (`1 <= s <= n/2`), and validate `ct_eq_32(SHA-256(spki_der), pin.spki_sha256)` AND `ct_eq_32(BLAKE3-256(0xE4 || 0x01 || u32_le(2) || spki_der), pin.key_id_b3)` (else `SIGN_KEY_UNPINNED`). Decode caps: blob `<= 64 MiB`, depth `<= 64`, no indefinite lengths or duplicate keys.
- **MCP `B2-obj` `json_schema` (Contract 2):** Any MCP tool configuring trust policy MUST use **`B2-obj` relaxed-string `json_schema`** (`additionalProperties: false`, zero `prefixItems`, unconstrained `{"type":"string"}` + post-parse `aion-ir` validation, `p99 <= 100 µs/tok`). Bytes in diagnostics use canonical `ByteLit` escaping (`RFC-011` §1.2).

---

## 4. Platform Verification Matrix, `dm-verity` & Chain Pinning Policy

| Platform | Offline Boot-Gate Verification Steps (Zero Network Fetch) | Platform-Specific Rule / Caveat |
| :--- | :--- | :--- |
| **Linux (`glibc`/`musl`)** | (1) `openat2(O_NOFOLLOW, RESOLVE_BENEATH\|RESOLVE_NO_SYMLINKS)` (`fstat`: `S_ISREG && st_nlink==1 && (mode & 0o022)==0`, uid match, `<= 64 MiB`); (2) stream `SHA-256` over open fd; (3) verify `.asig` (`0xE5`), `.atb` pin (`0xE4`), `.arl` (`0xE6`), `0xE7` chain; (4) copy verified bytes into sealed `memfd_create` (`RFC-008` §2.2) | Embedded `.note.aion.sig` ELF sections **cannot** replace detached `.asig` under `REQUIRE_SIGNED_ALL`. When `b0=HAS_DM_VERITY_ROOT` and `ENFORCE_DM_VERITY` are set, match `dm_verity_root` against active `DM_TABLE_STATUS` root digest (else `SIGN_DM_VERITY_MISMATCH`). Advisory `fs-verity` (`FS_IOC_MEASURE_VERITY`) optional. |
| **Windows (`Win64`/`ARM64`)** | Handle-based `CreateFileW` (`FILE_FLAG_OPEN_REPARSE_POINT`) + `GetFileInformationByHandle` (`nNumberOfLinks==1`, `<= 64 MiB`) + `WinVerifyTrust` (`WTD_REVOKE_NONE \| WTD_CACHE_ONLY_URL_RETRIEVAL`) + `.atb` `spki_sha256` pin + `.arl` check (+ optional `.asig` for AION capsules) | Required under HVCI/WDAC signed-only profiles (`authenticode_required: true`). Native execution runs on `INFRA-002` (`#42`). |
| **macOS (`Hardened Runtime`)** | Per-component `openat` + `O_NOFOLLOW` + `fstat` + `SecStaticCodeCheckValidity` against offline designated requirement + `.atb` `spki_sha256` pin + `.arl` check (+ optional `.asig`) | Zero boot-gate OCSP HTTP fetch; `16 KiB` Apple Silicon pages. Native execution runs on `INFRA-002` (`#42`). |

### 4.1 Certificate-Chain Pinning Rules (X.509 / Authenticode / Mach-O)
- **`PINNED_LEAF_ONLY` (`sig_flags.b1=1`):** Exact `ct_eq_32` match against an active `pin_role == LEAF_SIGNER` entry in `.atb`.
- **Bounded Chain Mode (`b1=0`):** Max chain depth **`<= 4`** (`ROOT_CA` -> `<= 2 INTERMEDIATE` -> `LEAF_SIGNER`); `BasicConstraints` `cA=true` on non-leaf, `KeyUsage` `digitalSignature` (leaf) / `keyCertSign` (CA), `EKU` `codeSigning` (`1.3.6.1.5.5.7.3.3`); strict validity window (`max_skew_s <= 300`). Hard-reject `MD5`, `SHA-1`, `RSA < 3072`, unknown critical extensions, or any revoked ancestor (`SIGN_CHAIN_INVALID`).

---

## 5. Offline CRL/OCSP Refresh, Anti-Rollback & Key-Rotation Transitions

1. **Out-of-Band Refresh (`tools/aion-trust-refresh`):** Runs outside the boot gate using Contract 5 `AionCapCtxV1` (`io.net`, `io.fs`, `clock.read`). Fetches DER CRLs / RFC 6960 OCSP responses (`<= 8 MiB` cap), verifies issuer signature and `thisUpdate <= now + 300s < nextUpdate`, merges emergency `BINARY_SHA256` blocklists, increments `snapshot_seq` strictly above persisted `last_seen_snapshot_seq`, signs with `REV_SIGNER`, and writes via `O_CREAT|O_EXCL|O_NOFOLLOW` + `fsync` + atomic `rename`.
2. **Anti-Rollback & Staleness Law:** Boot gate reads high-water `last_seen_snapshot_seq` from a `0600` owner-only state file (`SafeRelPath`). Reject `.arl` with `snapshot_seq < last_seen_snapshot_seq` (`SIGN_REV_ROLLBACK`). If `now > next_update_s`: fail closed (`SIGN_REV_STALE`) whenever `FAIL_CLOSED_STALE` (`rev_flags.b2`, mandatory in release/HVCI) is set; warn only in dev profile. Any `BINARY_SHA256` (`entry_kind=3`) match kills load immediately even if the signing cert is unexpired (`SIGN_KEY_REVOKED`).
3. **Scheduled Key Rotation (`b1=GRACE_OVERLAP`):** `old_key` signs `AionKeyRotationV1` (`old_key_epoch -> old_key_epoch + 1`). Both `old_key` and `new_key` pass handshake while `now <= grace_ends_unix_s` (`<= 30 d`); post-grace, `bundle.min_key_epoch` advances and `old_key` artifacts fail with `SIGN_KEY_EPOCH_EXPIRED`.
4. **Emergency Compromise (`b0=EMERGENCY_REVOKE_OLD`):** A single pinned offline `ROOT_CA` key (`signer_key_id_b3`, `sig_alg ∈ {1, 2}`) signs `AionKeyRotationV1` with `grace_ends_unix_s == 0`, requires `old_key.pin_flags & REVOKED_HARD` in `.atb`, and triggers `RFC-008` §5.3 slot-global `epoch_state` quiescent drain (`AION_DRAIN_TIMEOUT_MS = 5000`) to unload live compromised capsules safely. **No-Downgrade Law:** Never accept an older `0xE7` chain or downgrade `ED25519_PURE` to an unpinned OS anchor.

---

## 6. `AionAbiV1` Verification API, Shadow-`rustc` Mirror & Security Caps

```c
extern "C" AionStatus aion_trust_open_v1(const char* atb_rel, const char* arl_rel, const AionHostCaps* caps, const void** out_handle, uint64_t* out_size, uint64_t* out_align, AionDropFn* out_drop, void** out_drop_ctx);
extern "C" AionStatus aion_trust_verify_fd_v1(const void* handle, int64_t fd_or_h, uint32_t target_kind, const uint8_t* abi_fp_opt, const char* asig_rel, uint64_t now_s);
extern "C" void       aion_trust_close_v1(const void* handle, uint64_t size, uint64_t align, AionDropFn drop_fn, void* drop_ctx);
```

- **Contract 11 Ownership:** `out_handle` maps `PROT_READ` / `PAGE_READONLY` sealed `.atb`/`.arl` views; if heap-allocated inside a trust DLL, `pending_foreign_drops` pins the provider slot until `(*drop_fn)(drop_ctx, (void*)handle, size, align)` returns (matching `RFC-008` §3.1/§5.3). `abi_fp_opt` MUST point to 32 B (`0xFC`) whenever `sig_flags.b3==1` (`NULL` otherwise). No STL, exceptions, or RTTI cross the boundary.
- **Shadow-`rustc` Mirror (`RFC-002` §5.2, `#![forbid(unsafe_code)]`, `#![deny(unused_must_use)]`):** `#[must_use] VerifiedLib<'lib>` (`Send`, `!Sync` via `PhantomData<Cell<()>>`, `!Copy`, non-escaping `'lib`) is constructed **only** after digest + `.asig`/OS-anchor + pin + `.arl` + rotation checks pass and consumed once by `bind_vtable(self)` before publishing an `ExternVTable` (`RFC-008` §4.2).
- **Hard DoS & Hygiene Caps (Contract 10):** `.asig == 256 B` exact; `.atb <= 1 MiB` (`pin_count <= 256`, `rotation_count <= 64`); `.arl <= 4 MiB` (`entry_count <= 65536`); CRL/OCSP download `<= 8 MiB`; X.509 depth `<= 4`; target binary `<= 64 MiB`; `ct_eq_32` for every digest compare; zero raw private keys, DER blobs, host paths, `dlerror()`, or `WinVerifyTrust` HRESULTs in logs or diagnostics.

---

## 7. Contract 9 Diagnostics (`10` Codes, `<= 250` UTF-8 B, 4-Step Trim)

Canonical sorted 5-key compact RFC 8259 JSON (`error_code`, `minimal_counterexample_inputs`, `node_id`, `suggested_ast_repair_op`, `violated_clause_idx`), `encode_bytelit`-escaped (`<= 24` UTF-8 B/val), `SPEC-002` §6 4-step UTF-8 trim, enum-closed **`suggested_ast_repair_op <= 16` UTF-8 B**:

| `error_code` | `clause` | `suggested_ast_repair_op` | Trigger Condition |
| :--- | :---: | :--- | :--- |
| `SIGN_BAD_FORMAT` | `0` | `fix_asig_hdr` | Bad magic/version/`sig_alg`/reserved/flag bits or `.asig != 256 B` |
| `SIGN_SIG_INVALID` | `1` | `resign_artifact` | Signature verify fail, `target_sha256` mismatch, or time window fail |
| `SIGN_KEY_UNPINNED` | `1` | `pin_spki_key` | `key_id_b3` or `spki_sha256` absent from sealed `.atb` |
| `SIGN_KEY_REVOKED` | `2` | `rotate_ext_key` | Matched `KEY_ID_B3`, `SPKI_SHA256`, `BINARY_SHA256`, or `REVOKED_HARD` |
| `SIGN_KEY_EPOCH_EXPIRED` | `2` | `bump_key_epoch` | `key_epoch == 0` or `< bundle.min_key_epoch` (post-grace) |
| `SIGN_CHAIN_INVALID` | `1` | `fix_cert_chain` | X.509 depth `>4`, bad KU/EKU/`cA`, weak hash/RSA `<3072`, revoked CA |
| `SIGN_REV_STALE` | `3` | `refresh_arl` | `now > next_update_s` with `FAIL_CLOSED_STALE` set |
| `SIGN_REV_ROLLBACK` | `3` | `restore_arl_seq` | `.arl` `snapshot_seq < last_seen_snapshot_seq` |
| `SIGN_DM_VERITY_MISMATCH` | `4` | `rebind_verity` | `dm_verity_root` missing/mismatch under `ENFORCE_DM_VERITY` |
| `SIGN_ROTATION_INVALID` | `5` | `rechain_rot_e7` | Bad `0xE7` chain, `new != old + 1`, `old == new`, or bad emergency sig |

---

## 8. Live Verification Evidence, WSL2 Constraints & Remaining Exit Gates

- **Live Container Verifications (`2026-12-25`, Round 2):**
  - **`clang++ 23.1.8 -std=c++23 -O2 -Wall -Wextra -Werror` (`/tmp/verify_sign_trust_abi.cpp`):** `SIGN_TRUST_ABI_OK sig=256 trb=128 pin=128 rev_hdr=192 rev_ent=48 rot=256 max_atb=49280`; all `sizeof`/`alignof`/`offsetof`/`is_standard_layout_v`/`is_trivially_copyable_v`, `mprotect(PROT_READ)` sealing, and `ct_eq_32` passed.
  - **`rustc 1.101.0 --edition=2024 --crate-type=lib --emit=metadata -D unsafe_code -D unused_must_use` (`/tmp/verify_sign_trust_shadow.rs`):** **`RUSTC_SIGN_TRUST_OK`** (`0` `unsafe`; `VerifiedLib<'lib>` `#[must_use]`, `Send`, `!Sync`, `!Copy`, consuming `bind_vtable(self)`).
  - **`ESBMC 8.9.0` (`Bitwuzla 0.9.0`, `prlimit --as=8589934592 --cpu=5 --nofile=128 --core=0 --fsize=67108864 --overflow-check --unsigned-overflow-check --multi-property --no-pointer-check`, `/tmp/verify_sign_trust_esbmc.c`):** **`32/32` properties passed (`VERIFICATION SUCCESSFUL`, total solver `0.039s`, avg `0.001s/property`)** covering time/skew overflow safety, anti-rollback (`sseq >= lseen`), `30 d` CRL window, `new_ep == old_ep + 1`, `issued <= bundle_created + max_skew`, `sig_alg ∈ {1, 2}`, and scheduled/emergency signer & grace invariants.
  - **`/opt/aion-venv/bin/python3` (`blake3 1.0.12`, `cbor2 6.3.0`, `llguidance 1.11.0`, `cryptography 51.0.1` Ed25519 + P-256, `/tmp/verify_sign_trust_py.py`):** `SIGN_TRUST_PY_OK` — non-circular `.atb` (`1,280 B`, `rotation_count=2` embedded inside `.atb`, `pins_root=0866a21b0a7e` -> `rot0=dbf189cbe4e8` scheduled grace -> `rot1=3c531fd19de4` emergency `ROOT_CA` -> `bundle_b3=2bf1e6b3b758`), `.arl` (`0xE6`, `snap_b3=cb4001ecbacf`), real Ed25519 + low-`S` ECDSA-P256 `.asig` (`0xE5`), `Tuple-CBOR` `"Sg"` 11-tuple (`sg_ed=216 B`, `sg_p256=308 B`) + `"Sp"` 6-tuple (`171 B`); **`18/18` negative tamper checks** (including `bad_rot_chain`, `bad_emerg_grace`, `bad_emerg_signer`, `bad_rot_issued`, `bad_emerg_alg3`, `bad_spki_mismatch`, `bad_spki_missing`, `bad_p256_high_s`); **`10/10` Contract 9 diagnostics `<= 250 B` (`max=210 B`, all `repair_op <= 16 B`)**; micro-bench: **256-pin + 10,000-revocation binary search `0.53 µs`**, **Ed25519 verify `80.44 µs`** (`~4.0%` of `<= 2ms` boot gate); `B2-obj` `json_schema` `LLTokenizer("byte")` (`92` tok): **`compile=0.47 ms`, `p50=1.87 µs`, `p95=8.54 µs`, `p99=45.51 µs`**.
- **WSL2 Constraints:** Default WSL2 kernels lack mounted user `dm-verity` targets (unit CI validates `DM_TABLE_STATUS` parsing via mock descriptor; hardened Linux CI tests live `veritysetup`). Silicon toolchain caps remain unchanged (`AION_CUDA_TEST_MEM_CAP_MB=1536`, `nvcc -ccbin /usr/bin/g++-13 -arch=sm_120`, `llvm-mca -mcpu=znver4`, `spirv-val`).
- **Remaining Exit Gates (Macro-Phase B & Cross-Doc Sync):** (1) Implement `aion-runtime` `.asig`/`.atb`/`.arl` verifier + `tools/aion-trust-refresh` (`v0.3`); (2) run native `WinVerifyTrust` / `SecStaticCodeCheckValidity` CI in `INFRA-002` (`#42`); (3) run real `o200k_base`/`Llama-3`/`Qwen` `B2-obj` MCP latency gate (`p99 <= 100 µs/tok`); (4) register `0xE4..0xE7` and `SIGN_*` codes in `docs/00_MASTER_CONTRACTS.md` (Contract 1/9/11) upon `/approve`.
