# T27 Empirical Study (Round 3): Canonical Braced `.aion` vs `Tuple JSONL` & `JSON-Schema` Codecs

**Status:** Phase-A Empirical Study (`pipeline:research`, `semver:minor`, `milestone:v0.1`, Round 3)
**Contracts:** 1 (`0xA1..0xA4` `BLAKE3-256`), 2 (`~18`-prim AST & `llguidance <=100µs/tok`), 9 (role lock & `<=250B` diags), 10 (DoS caps), 11 (`ExternCppNode` / `Slice<u8>`)
**Upstream:** `T07` (`01_token_density_and_llguidance.md`), `RFC-010`, `SPEC-001`, `SPEC-002` | **Harness:** `/tmp/research_t27_bench.py` → `/tmp/research_t27_results.json`
**Decision Summary:** Adopt **`C1t_cc` — Pretty-Canonical Braced `.aion` (1 attr/line, 1 stmt/line, mandatory `,\n` on multiline `struct`/`storage`/`enum`/`match`, zero tabs, balanced `{}`, universal `::` incl. `alu::`/`simd::`, `ByteLit`, LF-terminated)** on disk (`189.4` clean `Tok-Code`, **0/3 orthogonal-edit merge conflicts**, `+9.2%` tokens vs single-line `C2t_cc` on clean BPE — **sensitive to `@attr` merge availability**, see §2.2), with **`C2t_cc`** (`173.4` tok) as compact wire form, **`B2` (`Tuple JSONL`, `207.6` tok)** / **`B2-obj` (`json_schema` `p99=55–74 µs` PASS on relaxed-string 8-arm `FnNode` subset; see §4.3)** for MCP/API tool calls, and **typed `Tuple-CBOR` (`.aib`, `299.9 B` mean)** for internal binary caches. Do **not** edit RFC/SPEC files here — spawn the `semver:major` RFC card (§7).

---

## 1. Research Questions, Round-3 Fixes & Honest Tokenizer Methodology

Round 1 had 50% unreachable seeds and `~c0000` dummy fillers. Round 2 fixed reachability and fillers, but left **3 methodological bugs** that Round 3 fixes inside `/tmp/research_t27_bench.py` (`83.8s` total, **all metrics + `slices_applied` integers persisted in `/tmp/research_t27_results.json`**): (1) removed all 67 AION/corpus-specific `Tok-Code` seeds (`12` `@attr`, `13` `.dot`, `38` `_sub`, `4` `:f/:u/:i/:b`) and added bottom-up BPE merge chains + a 4-variant sensitivity ablation (§2.2); (2) aligned `parse_aion_cc(..., strict_canonical=True, mode="c1t_cc"|"c2t_cc")` with the explicit `C1t_cc` trailing-comma rule (`12/12` pass, §5.2); (3) documented `json_schema`'s 8-arm relaxed-string subset, benchmarked strict regex `pattern` regressions, and logged `llguidance` `slices_applied` integers via `LLInterpreter` (§4.3).

- **Host & Runtime:** AMD Ryzen Threadripper 7960X (24C/48T), WSL2 Linux `6.6.87.2-microsoft-standard-WSL2 x86_64`; `/opt/aion-venv/bin/python3` (`Python 3.12.3`), `llguidance==1.11.0`, `cbor2==6.3.0`, `blake3==1.0.12`. **Offline container:** lacks real cached frontier BPE weights (`o200k_base`, `cl100k_base`, `Llama-3`, `Qwen`) (§7).
- **Two 100%-Reachable `128,256`-Vocab Synthetic BPE Tokenizers (`cl100k_base` regex, mixed-ASCII fillers):**
  - **`Tok-Code` (Clean-BPE, primary):** **`1,565/1,565` seeds reachable (`0` dead, asserted live)** — general JSON/C/Rust punctuation bigrams (`{"`, `":`, `","`, `->`, `=>`, `::`, `}\n`, `,\n`, etc.) + digits + ordinary bare/leading-space English & programming words built via **bottom-up pairwise BPE merge chains** (so `@intent` splits as `['@','intent']` rather than shattering to bytes). **Zero** AION `@attr`, corpus `.dot`, corpus `_sub`, or `:f/:u/:i/:b` cheat tokens.
  - **`Tok-Neutral`:** **`380/380` seeds reachable (`0` dead)** — generic English words only, **zero** JSON/Rust/AION syntax merges.
  - **Realistic Fillers (no `~c0000` hiding):** Remaining slots filled with 25% `tok*`, 25% `Tok*`, 25% `' w*'`, 25% `'_x*'`. Also reports tokenizer-independent **`cl100k` regex-chunk count**.
- **12-Node Corpus (`10` Core + `2` Bonus = all `7` top-level `SPEC-001` primitives):**
  1. `demo.hello_world` (`FnNode`, `ByteLit`), 2. `demo.main` (`FnNode`), 3. `io.write_stdout` (`ExternCppNode`), 4. `dsp.relu_fma` (`FnNode`, `@ext`), 5. `ring_dma_enqueue` (`FnNode`, `SetMut`, `:requires`/`:ensures`/`:policy`), 6. `aosoa_unpack_fp16` (`FnNode`, `ForLanes`, `SimdLaneOp`), 7. `route_by_residency` (`FnNode`, `Match`), 8. `ParticleTile16` (`Struct`), 9. `DiskFrameV2` (`StorageSchema`), 10. `ml.tiny_conv` (`MiniModelNode`). Bonus: 11. `dsp.Mode` (`Enum`), 12. `demo.mix` (`ModuleMix`).
- **12 Representations Evaluated (Real Encoders & Decoders on All Core Codecs):**
  `A` (RFC-010 JSONL + `ByteLit`), `B1` (`Tuple JSONL` explicit keys), `B2` (`Tuple JSONL` compact keys/tags), `B2-obj` (fixed-key compact objects, **zero `prefixItems` tuples**), `B3` (pure-positional array), `C1t_cc` (**pretty-canonical**, 1 attr/line, 1 stmt/line, mandatory `,\n` on multiline decls, `alu::`/`simd::`), `C2t_cc` (minified single-line, `alu::`/`simd::`), `C2_cc_ws` (spaced ingest), `C3_cc` (shorthand attrs + `alu::`), `D` (compact `S-Expr`), `CBOR` (verbose dict), and **`Tuple-CBOR` (`.aib`, typed AST-directed `bstr`)**.

---

## 2. Byte, Token & Git-Ergonomics Density Across Both 128K Tokenizers

### 2.1 Per-Node Measurements: `Bytes / Tok-Code (Clean-BPE) / Tok-Neutral`

| Node ID (`k`) | `A` | `B1` | `B2` | `B2-obj` | `C1t_cc` | `C2t_cc` | `C3_cc` | `D` | `CBOR` / `T-CBOR` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `demo.hello_world` (`Fn`) | `368/146/345` | `291/113/274` | `236/99/217` | `292/129/273` | `201/90/188` | `192/81/179` | `167/78/154` | `183/87/167` | `285 / 175 B` |
| `demo.main` (`Fn`) | `554/247/510` | `368/161/345` | `300/140/275` | `440/223/415` | `253/125/227` | `225/106/199` | `200/103/174` | `214/111/188` | `395 / 205 B` |
| `io.write_stdout` (`Ext`) | `500/212/474` | `437/185/423` | `345/158/329` | `393/183/377` | `331/161/326` | `327/154/322` | `303/152/298` | `228/108/220` | `396 / 259 B` |
| `dsp.relu_fma` (`Fn`) | `727/340/668` | `477/218/460` | `396/190/377` | `584/309/565` | `313/164/296` | `284/144/267` | `257/141/240` | `267/144/250` | `505 / 260 B` |
| `ring_dma_enqueue` (`Fn`) | `1452/698/1348` | `922/426/889` | `737/352/702` | `1131/608/1096` | `562/287/528` | `523/262/489` | `475/259/441` | `512/269/474` | `1009 / 480 B` |
| `aosoa_unpack_fp16` (`Fn`) | `1113/521/1028` | `746/347/696` | `610/295/558` | `862/451/810` | `527/275/487` | `504/257/465` | `464/254/425` | `465/246/408` | `808 / 426 B` |
| `route_by_residency` (`Fn`) | `1123/522/1093` | `750/346/735` | `605/299/588` | `854/452/837` | `538/274/526` | `503/253/496` | `468/250/461` | `513/273/481` | `840 / 440 B` |
| `ParticleTile16` (`Struct`) | `472/206/402` | `336/150/314` | `278/140/260` | `366/196/348` | `257/132/237` | `227/114/207` | `203/112/183` | `221/130/203` | `353 / 197 B` |
| `DiskFrameV2` (`Storage`) | `627/282/576` | `383/168/348` | `308/150/273` | `442/226/407` | `305/150/273` | `287/134/255` | `263/132/231` | `238/131/203` | `482 / 219 B` |
| `ml.tiny_conv` (`Model`) | `640/331/614` | `528/275/514` | `431/253/419` | `521/305/509` | `393/236/384` | `386/229/381` | `352/226/347` | `347/227/337` | `509 / 338 B` |
| *Bonus:* `dsp.Mode` (`Enum`) | `349/139/318` | `257/103/235` | `201/91/179` | `266/125/244` | `188/83/172` | `173/71/157` | `149/69/133` | `144/73/125` | `263 / 141 B` |
| *Bonus:* `demo.mix` (`Mix`) | `307/116/293` | `283/108/269` | `233/99/219` | `257/107/243` | `241/105/230` | `224/94/213` | `200/92/189` | `186/87/172` | `252 / 184 B` |

### 2.2 10-Node Core Mean Summary & 4-Variant `Tok-Code` Sensitivity Ablation

| Format | Mean B | vs `A` | `Tok-Code` (`B/tok`) | vs `A` | `Tok-Neutral` (`B/tok`) | `cl100k` Chunks |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **`A` (Verbose JSONL)** | `757.6 B` | `0.0%` | `350.5` (`2.16`) | `0.0%` | `705.8` (`1.07`) | `211.7` |
| **`B1` (Tuple JSONL explicit)** | `523.8 B` | `-30.9%` | `238.9` (`2.19`) | `-31.8%` | `499.8` (`1.05`) | `134.0` |
| **`B2` (Tuple JSONL compact)** | `424.6 B` | `-44.0%` | `207.6` (`2.05`) | `-40.8%` | `399.8` (`1.06`) | `131.6` |
| **`B2-obj` (Fixed-key compact)** | `588.5 B` | `-22.3%` | `308.2` (`1.91`) | `-12.1%` | `563.7` (`1.04`) | `207.0` |
| **`B3` (Pure-positional JSONL)** | `377.1 B` | `-50.2%` | `184.6` (`2.04`) | `-47.3%` | `354.2` (`1.06`) | `108.8` |
| **`C1t_cc` (Pretty-canonical `alu::`)** | `368.0 B` | `-51.4%` | `189.4` (`1.94`) | `-46.0%` | `347.2` (`1.06`) | `98.3` |
| **`C2t_cc` (Minified `alu::`)** | `345.8 B` | `-54.4%` | `173.4` (`1.99`) | `-50.5%` | `326.0` (`1.06`) | **`89.7`** |
| **`C2_cc_ws` (Spaced ingest `alu::`)** | `379.7 B` | `-49.9%` | `186.5` (`2.04`) | `-46.8%` | `355.7` (`1.07`) | `114.1` |
| **`C3_cc` (Shorthand `alu::`)** | `315.2 B` | `-58.4%` | **`170.7`** (`1.85`) | **`-51.3%`** | `295.4` (`1.07`) | `90.7` |
| **`D` (`S-Expr` + `ByteLit`)** | `318.8 B` | `-57.9%` | `172.6` (`1.85`) | `-50.8%` | **`293.1`** (`1.09`) | `102.7` |
| **`CBOR` (verbose dict, raw)** | `558.2 B` | `-26.3%` | n/a | n/a | n/a | n/a |
| **`Tuple-CBOR` (`.aib`, typed `bstr`)** | **`299.9 B`** | **`-60.4%`** | n/a | n/a | n/a | n/a |

**Tokenizer Sensitivity Ablation (10-Core Means — Exposing Round-2's `@attr` Artifact):**

| `Tok-Code` Variant | Seeds (`dead=0`) | `A` | `B2` | `B2-obj` | `C1t_cc` | `C2t_cc` | `C3_cc` | `D` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`clean_bpe` (R3 primary, 0 cheats + BPE chains)** | `1565/1565` | `350.5` | `207.6` | `308.2` | `189.4` | `173.4` | `170.7` | `172.6` |
| `clean_no_chains` (0 cheats, no subword chains) | `778/778` | `418.7` | `238.9` | `340.8` | `274.0` | `242.5` | `238.2` | `217.0` |
| `r2_minus_12_attrs` (R2 − only 12 `@attr` seeds) | `833/833` | `377.1` | `217.2` | `319.1` | **`249.1`** | `217.6` | `213.3` | `195.3` |
| `r2_orig_with_cheats` (R2, incl. 12 `@attr` seeds) | `845/845` | `377.1` | `217.2` | `319.1` | `214.8` | `212.6` | `213.3` | `195.3` |

**Key Findings (Revising Round-2 Headline Claims):**
1. **Option C's token advantage depends on bare-word BPE merge chains — NOT `@attr` cheats:** Removing Round-2's 12 `@attr` seeds *without* subword chains (`r2_minus_12_attrs`) shatters `\n@intent` to `['@','int','e','n','t']`, flipping `C1t_cc` to `249.1` (**+14.7% WORSE than `B2=217.2`**) and `C2t_cc` to `217.6` (**+0.4 worse than `B2`**). With realistic bottom-up BPE chains and **zero** AION/corpus cheats (`clean_bpe`), `C2t_cc` (`173.4`, `-16.5%` vs `B2`) and `C1t_cc` (`189.4`, `-8.8%` vs `B2`) still beat `B2` (`207.6`) — and beat `B2` in `Tok-Neutral` (`326.0`/`347.2` vs `399.8`) and `cl100k` chunks (`89.7`/`98.3` vs `131.6`). **Real frontier weights (`o200k_base`/`Llama-3`/`Qwen`) are still required to settle this definitively (§7).**
2. **Shorthand `C3_cc` IS slightly shorter in tokens (reversing Round 2):** `C3_cc` beats `C2t_cc` by **`-2.7` tok (`-1.6%`)** in `clean_bpe` (`170.7` vs `173.4`) and **`-4.3` tok** in `r2_minus_12_attrs` (`213.3` vs `217.6`). Reject `C3_cc` for **human readability & forfeited pretrained LLM priors**, *not* token count.
3. **Pretty-canonical `C1t_cc` trades tokens for clean git merges:** `C1t_cc` costs **`+16.0` `Tok-Code` (`+9.2%`)** and **`+22.2 B` (`+6.4%`)** over single-line `C2t_cc` on `clean_bpe` (not R2's `+1.0%`!), and up to `+31.5` tok if bare-word chains are absent. Live `git merge-file` 2-agent orthogonal-edit tests (`relu` `@intent` vs `@policy`, `relu` `@intent` vs `@ext`, `ring_dma` `@intent` vs `@policy`) produce **3/3 conflicts on `C2t_cc` (1 line)** vs **0/3 conflicts (3/3 clean auto-merge!) on `C1t_cc` (14–18 lines)**.
4. **Strict external JSON-Schema APIs (`B2-obj`):** Replacing `prefixItems` tuples with fixed-key objects (`additionalProperties: false`) costs **`+48.5%`** `Tok-Code` (`308.2` vs `207.6`).
5. **Typed `Tuple-CBOR` (`.aib`):** `299.9 B` (`-60.4%` vs `A`, `-46.3%` vs verbose CBOR `558.2 B`).

---

## 3. Worked Equivalence (`dsp.relu_fma` & `demo.hello_world`)

**`dsp.relu_fma`** (`0xA1`=`afdbca715e7d8d08`, `0xA2`=`9c5b9bfe03aeb0c4`, `0xA3`=`4e3393cd2492d064`, `0xA4`=`c253a8753412bf2d`):
- **`C1t_cc` (`313 B`, Recommended Canonical On-Disk `.aion`, LF-terminated):**
```aion
@epoch(1)
@intent("Fused multiply-add with ReLU clamp")
@provenance(architect,1,aion.init)
@effects(pure)
@ext{acme.owner="dsp"}
@fp(strict)
fn dsp.relu_fma(bias:f32,gain:f32,x:f32)->out:f32{
  let t:f32=alu::fma<f32>(x,gain,bias)[rounding=rn];
  if(alu::flt<bool>(t,f32(0.0))){
    f32(0.0)
  }else{
    t
  }
}
```
- **`C2t_cc` (`284 B`, compact wire):** `@epoch(1)@intent("Fused multiply-add with ReLU clamp")@provenance(architect,1,aion.init)@effects(pure)@ext{acme.owner="dsp"}@fp(strict)fn dsp.relu_fma(bias:f32,gain:f32,x:f32)->out:f32{let t:f32=alu::fma<f32>(x,gain,bias)[rounding=rn];if(alu::flt<bool>(t,f32(0.0))){f32(0.0)}else{t}}`
- **`B2` (`396 B` incl. LF):** `{"E":1,"b":["L","t","f32",["A","fma","f32",[["r","x"],["r","gain"],["r","bias"]],null,"rn"],["I",["A","flt","bool",[["r","t"],["l","f32",0.0]]],["l","f32",0.0],["r","t"]]],"e":["pure"],"f":"strict","i":"dsp.relu_fma","in":[["bias","f32"],["gain","f32"],["x","f32"]],"k":"Fn","m":"Fused multiply-add with ReLU clamp","out":[["out","f32"]],"p":["architect",1,"aion.init"],"x":{"acme.owner":"dsp"}}`
- **`B2-obj` (`584 B` incl. LF):** `{"E":1,"b":{"i":{"c":{"a":[{"k":"r","n":"t"},{"k":"l","t":"f32","v":0.0}],"k":"A","o":"flt","t":"bool"},"e":{"k":"r","n":"t"},"k":"I","t":{"k":"l","t":"f32","v":0.0}},"k":"L","n":"t","t":"f32","v":{"a":[{"k":"r","n":"x"},{"k":"r","n":"gain"},{"k":"r","n":"bias"}],"k":"A","o":"fma","rn":"rn","t":"f32"}},"e":["pure"],"f":"strict","i":"dsp.relu_fma","in":[{"n":"bias","t":"f32"},{"n":"gain","t":"f32"},{"n":"x","t":"f32"}],"k":"Fn","m":"Fused multiply-add with ReLU clamp","out":[{"n":"out","t":"f32"}],"p":{"author":"architect","epoch":1,"tool":"aion.init"},"x":{"acme.owner":"dsp"}}`
- **`demo.hello_world` `ByteLit` wire:** `C2t_cc` (`192 B`) uses `io.write_stdout(b"Hello, world!\n")->i32`; `B2` (`236 B`) uses double-escaped valid JSON **`["C","io.write_stdout",[["b","Hello, world!\\n"]],"i32"]`**.

---

## 4. Full `12/12` Live `llguidance 1.11.0` Benchmarks (Realistic Mixed-ASCII `128K` Vocab)

> [!WARNING]
> **Critical Finding (Consistent with `SPEC-002` §9):** On realistic mixed-ASCII `128,256` tokens, **ALL custom Lark grammars** trigger full regex-trie scans (**`slices_applied_sum=0`**, logged live via `LLInterpreter`) and **exceed Contract 2's `<=100 µs/tok` on `p95`/`p99`**. **`llguidance`'s native `json_schema` compiler activates built-in JSON string slicing (`slices_applied_sum=26–101`) — delivering `p95=24–57 µs`, *specifically* when string fields stay unconstrained (`type: string`) (§4.3).**

### 4.1 Complete `12/12` Node Matrix (`Tok-Code` Clean-BPE, `warmup=3`, `iters=15`, `gc.collect()`, `slices=None`; µs/tok, ms/node)

| Node ID | `A` `p95/p99 (IQR) / tot` | `B1` `p95/p99 (IQR) / tot` | `B2` `p95/p99 (IQR) / tot` | `C1t_cc` `p95/p99 (IQR) / tot` | `C2t_cc` `p95/p99 (IQR) / tot` |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `demo.hello_world` | `477.0/707.6 (109.3) / 12.07` | `522.8/707.9 (51.5) / 11.42` | `481.2/606.5 (26.0) / 9.71` | `763.9/1430.3 (480.9) / 17.88` | `668.1/1080.2 (350.9) / 15.06` |
| `demo.main` | `433.6/645.2 (188.6) / 15.55` | `407.2/467.5 (13.7) / 11.44` | `444.9/665.6 (166.0) / 12.28` | `609.8/941.9 (358.5) / 25.88` | `599.2/999.5 (379.3) / 23.87` |
| `io.write_stdout` | `441.8/586.2 (107.2) / 12.06` | `458.9/656.0 (70.8) / 12.51` | `451.1/657.7 (46.5) / 11.29` | `528.0/749.1 (113.7) / 16.34` | `484.3/703.2 (79.6) / 15.52` |
| `dsp.relu_fma` | `428.7/545.6 (63.7) / 20.30` | `438.6/680.3 (213.8) / 18.62` | `457.0/647.2 (68.7) / 18.37` | `720.7/1110.1 (175.4) / 40.78` | `509.5/655.9 (97.1) / 31.91` |
| `ring_dma_enqueue` | `405.2/538.5 (131.3) / 34.47` | `443.2/672.7 (162.2) / 29.54` | `453.9/720.3 (195.5) / 30.33` | `545.7/671.6 (115.5) / 57.39` | `520.7/748.5 (73.6) / 54.94` |
| `aosoa_unpack_fp16` | `415.9/483.0 (18.3) / 23.94` | `430.8/542.2 (29.8) / 21.17` | `452.3/679.3 (97.8) / 21.44` | `549.3/762.9 (104.9) / 43.84` | `493.2/650.7 (110.6) / 40.50` |
| `route_by_residency` | `425.7/605.0 (107.8) / 30.06` | `440.3/656.1 (115.5) / 24.99` | `438.2/540.8 (31.4) / 23.29` | `551.1/728.6 (234.7) / 45.97` | `473.3/531.2 (37.5) / 41.84` |
| `ParticleTile16` | `407.2/462.2 (18.9) / 12.47` | `467.7/688.9 (130.6) / 13.57` | `416.6/507.2 (27.7) / 11.60` | `547.1/586.6 (21.9) / 26.61` | `438.7/582.7 (67.3) / 20.69` |
| `DiskFrameV2` | `403.6/440.7 (7.7) / 12.17` | `406.7/497.9 (9.3) / 10.43` | `408.7/508.0 (3.9) / 10.14` | `539.5/600.1 (49.8) / 12.49` | `419.3/490.1 (14.2) / 9.00` |
| `ml.tiny_conv` | `390.5/444.7 (6.7) / 13.90` | `422.3/603.7 (25.7) / 15.46` | `412.6/523.9 (42.1) / 13.73` | `451.4/670.6 (125.5) / 17.49` | `466.4/716.8 (133.8) / 17.95` |
| *Bonus:* `dsp.Mode` | `433.3/599.0 (127.1) / 10.05` | `414.1/522.6 (4.8) / 8.74` | `417.7/594.6 (9.7) / 8.54` | `551.8/656.0 (35.1) / 12.47` | `572.3/861.4 (77.9) / 10.81` |
| *Bonus:* `demo.mix` | `536.8/875.4 (261.7) / 17.33` | `426.0/562.8 (32.6) / 15.06` | `421.6/597.4 (23.0) / 14.77` | `426.0/565.1 (21.5) / 14.69` | `439.4/615.7 (14.4) / 14.61` |
| **10-Core Med/Mean** | **`420.8/542.0 / 18.70`** | **`439.5/656.1 / 16.92`** | **`448.0/626.8 / 16.22`** | **`548.2/738.8 / 30.47`** | **`488.8/679.5 / 27.13`** |

- **`Tok-Neutral` `12/12` Summary (10-Core Med `p95/p99` / Mean Total):** `A` `56.6/484.0 µs` (`23.24 ms`), `B1` `394.1/489.6 µs` (`19.81 ms`), `B2` `410.1/600.2 µs` (`19.64 ms`), `C1t_cc` `503.7/664.6 µs` (`37.45 ms`), `C2t_cc` `456.5/618.9 µs` (`34.50 ms`). Total CPU ratio `C2t_cc / B2` = **`1.67×`** (`Tok-Code` mean: `27.13/16.22`) and **`1.76×`** (`Tok-Neutral` mean: `34.50/19.64`), up to `1.80×` on `route_by_residency` (`41.84/23.29 ms`), while `C2t_cc` beats `B2` on `DiskFrameV2` (`9.00` vs `10.14 ms`) and `demo.mix` (`14.61` vs `14.77 ms`).
- **Full `12/12` Lark Acceptance Verified:** `A`: `12/12`, `B1`: `12/12`, `B2`: `12/12`, `C1t_cc`: `12/12`, `C2t_cc`: `12/12`, `D`: `12/12`. (`D` 4-node `Tok-Code`: `hello` `12.05 ms`, `relu` `23.93 ms`, `aosoa` `26.46 ms`, `route` `41.21 ms` — `p95=472.2–552.5 µs`, `p99=565.5–631.2 µs`.)
- **Direct `LLInterpreter` `slices_applied` on Lark (`dsp.relu_fma`):** `B2` `slices_sum=0` (`trie_sum=4,099,955`), `C1t_cc` `slices_sum=0` (`trie_sum=9,253,999`), `C2t_cc` `slices_sum=0` (`trie_sum=8,416,967`). `slices=[]` ablation confirms zero benefit (`B2` `p95`: `457.0` `None` vs `409.5` `[]`; `C2t_cc`: `509.5` vs `457.2 µs`).

### 4.2 Equalized `Silicon Specialist` Role Locks (`20`-Key `Policy` + `px`/`bx`/`x` + `@variant`)

Both grammars match `SPEC-002` §2.1 ACLs (**all 20 sorted `Policy` keys**, `@policy_ext`/`px`, `@body_ext`/`bx`, `@ext`/`x`, and `@variant`/`vs`; post-parse `aion-ir` enforces `fp_reassoc_max_ulp == max_ulp == 0` under `:fp :strict` or Tier-2, `aion.*` reservation, 50-key shadow ban, matching `<ns>.fallback`, and `breaker` RO):

| Grammar (`Tok-Code`, `3w/15i`) | Compile | `n_tok` | `ff%` | `p50` | `p95` | `p99` (`IQR`) | Max | Total | Attacks Blocked |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`C_SPEC_CC` (equalized)** | `3.97 ms` | **`78`** | `25.6%` | `32.2 µs` | `459.6 µs` | `620.3 µs` (`18.1`) | `989.6 µs` | `16.19 ms` | **`8/8`** (`@requires`, `@ensures`, `@effects`, `@oracle`, `@contract_ext`, `@fp`, unsorted & dup `@policy`) |
| **`B2_SPEC` (equalized)** | **`3.64 ms`** | `107` | **`36.4%`** | **`14.9 µs`** | **`408.2 µs`** | **`453.1 µs` (`10.0`)** | **`534.8 µs`** | **`6.86 ms`** | **`8/8`** (`rq`, `en`, `e`, `so`, `f`, `cx`, unsorted & dup `po`) |

### 4.3 Draft 2020-12 `JSON-Schema` (`B2` vs `B2-obj`) — Subset Scope, Strict Regex Regression & Logged `slices_applied`

> [!IMPORTANT]
> **Not Apples-to-Apples With Strict Lark Grammars:** `SCHEMA_B2_FN_PREFIX` and `SCHEMA_B2OBJ_FN` cover **only an 8-arm `FnNode` subset** (omitting `ForLanes`, `SimdLaneOp`, `Match`, `SetMut`, `SliceView`, `Field`, `Policy`, and the other 6 node kinds) and use **unconstrained `"type": "string"`** for `m`, `b`, types, `p.tool`, `x` values (and `i` in `B2-obj`). **Live check confirms both relaxed schemas ACCEPT non-canonical `ByteLit` `'\\x41\\xFF'`.** Architectural rule: **`json_schema` achieves `p99=55–74 µs` specifically by keeping string fields unconstrained (`type: string`) during decoding and enforcing canonical `ByteLit`/`ShortStr`/`ident` rules post-parse in `aion-ir`.**

| `llguidance` `json_schema` (`Tok-Code`, `3w/15i`) | Compile | `n_tok` | `p50` | `p95` | `p99` (`med`, `IQR`) | Max | Total | `slices` / `trie_sum` | Contract 2 (`<=100 µs`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `B2` (`prefixItems`, relaxed, `relu`) | `0.98 ms` | `190` | `12.9` | `38.2` | `431.2` (`410.2`, `14.6`) | `515.4` | `4.70 ms` | **`72`** / `527K` | `p95` PASS (`p99` FAIL) |
| `B2` (`prefixItems`, relaxed, `hello`) | `0.97 ms` | `99` | `13.1` | `57.4` | `432.4` (`428.3`, `10.0`) | `463.8` | `3.24 ms` | **`26`** / `508K` | `p95` PASS (`p99` FAIL) |
| **`B2-obj` (fixed-key, relaxed, `relu`)** | `1.12 ms` | `309` | **`12.0`** | **`24.2`** | **`74.3`** (`56.2`, `3.4`) | `125.8` | `4.34 ms` | **`101`** / `40K` | **`p95 & p99 PASS*`** |
| **`B2-obj` (fixed-key, relaxed, `hello`)** | `1.10 ms` | `129` | `12.8` | `31.6` | **`55.0`** (`52.0`, `5.0`) | **`93.9`** | **`2.03 ms`** | **`35`** / `12K` | **`p95/p99/max PASS*`** |
| *Ablation:* `B2-obj` `slices=[]` (`relu`) | `0.99 ms` | `309` | `12.7` | `529.6` | `561.3` (`548.0`, `16.1`) | `1120.2` | `16.22 ms` | **`0`** / `3,710K` | **FAIL (`21.9×` `p95`)** |
| *Strict:* `B2-obj` + `m` `ShortStr` regex (`relu`) | `1.17 ms` | `309` | `12.6` | `28.2` | `95.5` (`78.5`, `2.3`) | `655.5` | `5.27 ms` | `100` / `207K` | borderline (`max=655`) |
| *Strict:* `B2-obj` + `m`/`i`/`ByteLit` (`relu`) | `1.19 ms` | `309` | `12.6` | `31.9` | **`416.0`** (`408.6`, `11.1`) | `685.5` | `6.96 ms` | `99` / `706K` | **`p99` FAIL (`5.6×`)** |
| *Strict:* `B2-obj` + `m`/`i`/`ByteLit` (`hello`) | `1.32 ms` | `129` | `13.4` | **`403.6`** | **`587.9`** (`581.3`, `10.7`) | `665.3` | `5.67 ms` | `32` / `1,053K` | **FAIL (`12.8×` `p95`)** |

*(`*` Relaxed 8-arm `FnNode` subset only; `slices` = `slices_applied_sum` and `trie_sum` = `trie_nodes_walked_sum` from `LLInterpreter`. Strict `B2-obj` rejects `'\\x41\\xFF'`; OpenAI/Gemini restrict `prefixItems`, favoring `B2-obj`.)*

---

## 5. Bijection, `ByteLit` Double-Escaping, Trailing-Comma Law & `B2` Table

- **12/12 Strict Bijection & 4-Way `BLAKE3-256` Parity:** `parse_aion_cc(c1t_cc, strict_canonical=True, mode="c1t_cc")`, `parse_aion_cc(c2t_cc, strict_canonical=True, mode="c2t_cc")`, `from_tuple_json`, `from_cbor`, and typed `from_tuple_cbor` achieve **12/12 AST equality, idempotency, comment/ws invariance, anti-spec-tampering, and identical `0xA1..0xA4` digests** (`34.95 µs/node` over `6,000` Python hashes).
- **Regression Suites (All Green):** **`alu::` literal safety** (`@intent`/`@ext` intact); **typed `Tuple-CBOR` safety** (param `"b"`, `@ext` `["b","é"]`/`["b","hello"]` round-trip intact); **`24/24` strict parser rejects** (`16` lexical/canonical: CRLF, tabs, missing LF, unclosed/nested `/*`, comments in canonical, dup `@attr`, unsorted/dup/trailing-comma `@ext`, reserved keywords `let`/`fn`/`alu`, dotted param `a.b`, non-`Ident` `provenance.tool`, hyphen expr `a-b`; **+ `8` trailing-comma mode rejects:** `4` `C1t_cc` missing-comma & `4` `C2t_cc` trailing-comma across `struct`/`storage`/`enum`/`match`); **`8/8` extended AST checks** (`@ref`, `SetMut` `@order`, 4-slot recursive ext, `EnumLit`, `StructLit`, `for`, `Option`, `Result`, `Array`, `@fp`, `@variant`).

### 5.1 Canonical `ByteLit` Escape Matrix (Reconciled `<=4096 B` Cap)

| Byte Class / Range | `.aion` (`C1t_cc`/`C2t_cc`) | `Tuple JSONL` (`B2` JSON wire) | `Tuple-CBOR` (`.aib`) | Canonical Rule |
| :--- | :---: | :---: | :---: | :--- |
| `0x20..0x21`, `0x23..0x5B`, `0x5D..0x7E` | raw ASCII | raw ASCII in `["b","..."]` | raw byte | Printable raw; `\x41`/`\\x41` **rejected** |
| `0x22` (`"`), `0x5C` (`\`) | `\"`, `\\` | **`\\\"`**, **`\\\\`** (JSON-esc) | raw byte | Mandatory short escape |
| `0x0A`, `0x0D`, `0x09` | `\n`, `\r`, `\t` | **`\\n`**, **`\\r`**, **`\\t`** | raw byte | Short escape; `\x0a`/`\x0d`/`\x09` & raw `\n` **rejected** |
| `0x00..0x08`, `0x0B..0x0C`, `0x0E..0x1F`, `0x7F..0xFF` | `\xhh` (lower) | **`\\xhh`** (lower) | raw byte | Lowercase hex; `\xFF`, `\0`, `\b`, `\u0041`, `\x00` **rejected** |

*(**Live-verified:** `9/9` valid in Python+`json.loads()`+Lark `B2` & `C2t_cc`; `14/14` bad `.aion` rejected; `16/16` bad JSON wire payloads rejected. Inline `ByteLit <= 4096 B` decoded (`<= 16 KiB` `C2t_cc` / `<= 20 KiB` `B2` wire, `< 32 KiB` ceiling; `<= 2048` tok also enforced — larger blobs go in `.aib`).)*

### 5.2 Canonical Trailing-Comma Law (`[R2-B1]` Resolved), Whitespace & Grammar Snippets

- **Trailing-comma law:** **`C1t_cc` (multiline `.aion`)** *requires* `,\n` on every `struct`/`storage`/`enum`/`match` entry (clean 1-line git diffs); **`C2t_cc` (single-line wire)** *forbids* trailing commas there; **both modes** *forbid* trailing commas in `@ext`, ext arrays, `@policy`, `params`, call args, and `alu::`/`simd::` brackets. Verified `12/12` under `strict_canonical=True` (`mode="c1t_cc"` vs `"c2t_cc"`).
- Reserved-keyword binding bans (`let`/`fn`/`alu`, etc.) are enforced post-parse in `parse_aion_cc`/`aion-ir` (not Lark terminals).
- Exact 2-space canonical indent for `C1t_cc` (vs permissive `ws: /[ ]*/` in `LARK_C1T_CC`) is enforced post-parse in `parse_aion_cc`/`aion-ir`.

```lark
// C1t_cc / C2t_cc single-escaped canonical ByteLit (bans redundant \x41, \x0a, \x0d, \x09)
byte_body_c: /([\x20\x21\x23-\x5b\x5d-\x7e]|\\["\\nrt]|\\x(?:0[0-8bcef]|1[0-9a-f]|7f|[89a-f][0-9a-f]))*/
// A / B1 / B2 / B2_SPEC RFC-8259-valid double-escaped ByteLit (blocks invalid JSON \x00 & raw \n)
byte_body_j: /([\x20\x21\x23-\x5b\x5d-\x7e]|\\\\\\"|\\\\\\\\|\\\\[nrt]|\\\\x(?:0[0-8bcef]|1[0-9a-f]|7f|[89a-f][0-9a-f]))*/
// C1t_cc mandatory ',\n' multiline entries (aligned with parse_aion_cc(strict_canonical=True, mode="c1t_cc"))
struct_decl: "struct " ident " align(" align_val ")" (" layout(" layout ")")? (" pad(" pad_val ")")? "{\n" (ws sfield ",\n")+ "}"
// Equalized Specialist patch envelopes (all 20 sorted Policy keys + px/bx/x + @variant; 8/8 blocked)
spec_patch: annot_pol? annot_pext? annot_bext? annot_ext? annot_variant* "@body{" expr "}"  // C_SPEC_CC
b2_spec: "{" "\"b\":" b2_expr (",\"bx\":" ext_map)? (",\"po\":" policy)? (",\"px\":" ext_map)? (",\"vs\":" b2_variants)? (",\"x\":" ext_map)? "}"
```

### 5.3 Complete Option `B2` Compact Key, Tag & `.aim`/Epoch-2 Mapping Table

| Category | Exact `B2` Compact Key / Tag → `SPEC-001`/`SPEC-002` Canonical Name |
| :--- | :--- |
| **Top-level common + Epoch-2** | `E`→`lang_epoch`, `k`→`k`, `i`→`id`, `m`→`intent`, `p`→`provenance`, `e`→`effects`, `L`→`latency_budget_us`, `f`→`fp`, `nm`→`nan_mode` *(E2)*, `in`→`inputs`, `out`→`outputs`, `b`→`body`, `po`→`policy`, `rq`→`requires`, `en`→`ensures`, `so`→`scalar_oracle`, `vs`→`variants`, `x`→`ext`, `px`→`policy_ext`, `bx`→`body_ext`, `cx`→`contract_ext` |
| **Top-level kind-specific** | `ab`→`abi`, `li`→`lib_id`, `sv`→`semver`, `sy`→`symbol`, `tr`→`trampoline`, `mx`→`mxcsr_guard`, `vz`→`vzeroupper`, `rt`→`rtld`, `df`→`drop_fn`, `mh`→`model_hash`, `q`→`quant`, `rn`→`runtime`, `al`→`align`, `fl`→`fields`, `pd`→`padding`, `rl`→`runtime_layout`, `ed`→`endian`, `rs`→`runtime_struct`, `tb`→`trunc_bounds`, `tt`→`tag_type`, `ex`→`exhaustive`, `im`→`imports`, `ep`→`exports`, `nd`→`nodes`, `ar`→`aim_ref` |
| **Node `k` discriminators (7)** | `Fn`→`FnNode`, `Ext`→`ExternCppNode`, `Mdl`→`MiniModelNode`, `St`→`Struct`, `Sg`→`StorageSchema`, `En`→`Enum`, `Mx`→`ModuleMix` |
| **`Expr` & Atom tags (22)** | `L`→`Let`, `M`→`SetMut`, `I`→`If`, `X`→`Match`, `FR`→`ForRange`, `FL`→`ForLanes`, `C`→`Call`, `F`→`Field`, `SV`→`SliceView`, `A`→`ScalarAlu`, `V`→`SimdLaneOp`, `l`→`Lit`, `b`→`ByteLit`, `r`→`Ref`, `u`→`Unit`, `R`→`ResidencyLit`, `fc`→`FpConst`, `AL`→`ArrayLit`, `EL`→`EnumLit`, `OL`→`OptionLit`, `RL`→`ResultLit`, `SL`→`StructLit` |
| **`Pattern` tags (10)** | `PB`→`PatBind`, `PE`→`PatEnum`, `PL`→`PatLit`, `PO`→`PatOption`, `POr`→`PatOr`, `PRg`→`PatRange`, `PR`→`PatResidency`, `PRs`→`PatResult`, `PS`→`PatStruct`, `PW`→`PatWild` |
| **`Type` tags (10 non-scalar)** | `N`→`Named`, `H`→`Handle`, `S`→`Slice`, `SM`→`SliceMut`, `Ar`→`Array`, `Ba`→`Batch`, `Ve`→`Vec`, `Rs`→`Result`, `Op`→`Option`, `DS`→`DiskSpan` |
| **`.aim` manifest (verbose JSONL)** | `kind`, `module_id`, `package_mode`, `entry_nodes`, `extern_libs`, `capsules[]` (`id`, `isa_mask`, `path`, `lang_epoch`, `contract_hash`, `prev_contract_hash`, `upgrade_chain_hash`, `min_reader_epoch`, `epoch_skew_policy`) |

---

## 6. Architecture, Contract 9/10 Security Bounds & `AutoUpgrade` Matrix

| Criterion | `A` (JSONL) | `B2` (Tuple) | `B2-obj` (Obj) | **`C1t_cc` (On-Disk)** | `C2t_cc` (Wire) | `D` (`S-Expr`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **10-Core Mean Bytes** | `757.6 B` | `424.6 B` | `588.5 B` | **`368.0 B`** | `345.8 B` | `318.8 B` |
| **`Tok-Code` (Clean-BPE) / `Tok-Neutral`** | `350.5`/`705.8` | `207.6`/`399.8` | `308.2`/`563.7` | **`189.4`/`347.2`** | `173.4`/`326.0` | `172.6`/`293.1` |
| **Orthogonal-Edit 3-Way Merge** | Conflict (1L) | Conflict (1L) | Conflict (1L) | **0/3 Conflicts!** | Conflict (1L) | Conflict (1L) |
| **128K `llg` `p95` (`json_schema*` / Lark)** | — / `420.8 µs` | **`38.2 µs*`** / `448.0` | **`24.2 µs*`** (`p99=74.3*`) | — / `548.2 µs` | — / `488.8 µs` | — / `543.5 µs` |
| **Recommended Role** | Superseded | **Fast MCP Codec** | **Strict API Schema*** | **Primary `.aion`** | Optional IPC | Rejected |

*(`*` Unconstrained-string 8-arm `FnNode` subset; canonical `ByteLit`/`ShortStr`/`ident` rules MUST run post-parse in `aion-ir`, §4.3.)*

1. **Why NOT Embedded CBOR Inside `.aion`:** Breaks UTF-8, line diffs, `git blame`, and `llguidance` masking. Keep binary blobs in separate content-addressed **`.aib`** files (`Tuple-CBOR`, `299.9 B` mean), retaining `0xA1..0xA4` hashes over normalized canonical CBOR maps.
2. **Contract 9 `<=250` UTF-8 B Diagnostics:** Every codec failure emits sorted-key canonical JSON `<=250 B` using `SPEC-002` §6's 4-step trim and canonical `SPEC-001` names; malformed `ByteLit` counterexamples are sanitized with ASCII-safe `encode_bytelit` (live-verified worst-case **`236 B`**, `BYTELIT_CAP_EXCEEDED` = **`214 B`**). New codes: `UNCLOSED_BLOCK_COMMENT`, `BANNED_TAB_OR_CRLF`, `NON_CANONICAL_BYTELIT`, `BYTELIT_CAP_EXCEEDED`, `DUPLICATE_ATTR`.
3. **Contract 10 & 4-Slot Ext Bounds:** Node `<=32 KiB`; `AST depth<=64`; tokens `<=2048` (`C1t_cc` mean `189.4` = **`10.8×` headroom** on `clean_bpe`); `unroll<=16`; `id<=128 B`; `CSymbol<=128 B`; `NsKey<=64 B`; `SafeRelPath<=256 B`; `ShortStr<=160` UTF-8 B; `sizeof<=64 MiB`; recursion `<=32`; inline `ByteLit<=4096 B` decoded (`<=32 KiB` wire / `<=2048` tok); **no `null` in `ExtVal`**; Ryū finite `jfloat`; duplicate keys/attrs banned; `.aim` `O_NOFOLLOW`/`RESOLVE_BENEATH`. **Ext caps (`<=8` keys/map, `<=16` elems/arr, depth `<=4`, `<=1024 B`/slot, `<=2048 B` total)** measured on canonical RFC 8259 JSON slot-value encoding across both `C1t_cc` and `B2`. Enforce `aion.*` reservation + 50-key `RESERVED_CONTRACT_KEYS` all-segment ban.
4. **`AutoUpgrade` (`R1..R5`, `0xB3..0xB5`) & Epoch Decision:** `R1..R5` operate on normalized AST while preserving unknown vendor `ext`/`policy_ext`/`body_ext` identically across `C1t_cc`↔`B2`↔`Tuple-CBOR`. **Epoch decision for RFC card (§7):** `ByteLit` is an 11th leaf atom (`semver:major` per `SPEC-002` §1) — redefine pre-freeze Epoch 1 or bump to Epoch 2 with deterministic `AutoUpgrade`.
5. **Dual-Grammar Cache Key & Hot-Reload (`SPEC-002` §7):** Keyed by `(lang_epoch, role, grammar_hash, tokenizer_vocab_hash, llg_version, slices_config)` independently for `.aion` (`C1t_cc`/`C_SPEC_CC` Lark) and MCP (`B2`/`B2-obj` `json_schema` + post-parse `aion-ir` string validation); 4-phase swap, `30s` drain timeout (`GRAMMAR_RETIRE_TIMEOUT`).

---

## 7. Threats to Validity, Structured Child Card & Validation Gates

- **Honest Disclaimers & Gaps:** (1) **No real frontier BPE weights:** offline container lacks `o200k_base`/`cl100k_base`/`Llama-3`/`Qwen`; synthetic `Tok-Code` results are sensitive to subword merge chains (§2.2). (2) **`json_schema` subset & relaxed strings:** `SCHEMA_B2_FN_PREFIX`/`SCHEMA_B2OBJ_FN` cover only an 8-arm `FnNode` subset with unconstrained `type: string`; adding strict `ByteLit`/`ShortStr`/`ident` `pattern`s pushes `B2-obj` to `p99=416–588 µs` (`p95=404 µs` on `hello`), breaking Contract 2. (3) **Custom Lark regex gap:** realistic mixed-ASCII `128K` vocab yields `slices_applied=0` and `p95=421–548 µs` across all custom Lark grammars. (4) **No live LLM edit-accuracy or API schema probe**, and remaining full-AST fuzzing / `AutoUpgrade` `R1..R5` conformance lives in `crates/aion-ir`.
- **Structured `spawn_child_cards` Proposal (Requires Human `/approve` from `kuncarous`):**
  ```yaml
  title: "Adopt C1t_cc (.aion) + B2/B2-obj (MCP JSON-Schema, post-parse string check) + Typed Tuple-CBOR (.aib) + ByteLit"
  pipeline: rfc
  labels: ["semver:major", "milestone:v0.1", "approval_gate:kuncarous /approve"]
  targets:
    - docs/00_MASTER_CONTRACTS.md          # Contracts 1, 2, 9, 10
    - docs/rfcs/RFC-001_canonical_ast_and_containers.md
    - docs/rfcs/RFC-010_complete_language_syntax_and_grammar.md
    - docs/specs/SPEC-001_complete_ast_nodes_and_op_catalog.md
    - docs/specs/SPEC-002_syntax_extensibility_and_epoch_evolution.md
    - docs/_LANG_INDEX.md
  exit_gates:
    - Decide pre-freeze Epoch 1 redefinition vs Epoch 2 bump (+ AutoUpgrade R1..R5 for ByteLit)
    - Re-benchmark C1t_cc/C2t_cc/C3_cc/B2/B2-obj on real o200k_base, cl100k_base, Llama-3, and Qwen weights
    - Expand json_schema benchmarks to full 22-expr/7-node/Policy schemas & verify post-parse ByteLit/ShortStr/ident enforcement in aion-ir
    - Enforce C1t_cc mandatory ',\n' trailing-comma law, exact 2-space indent, and reserved-keyword bans in crates/aion-ir
    - Verify dual-grammar hot-reload (C_SPEC_CC Lark + B2/B2-obj json_schema) & inline ByteLit <=4096 B cap / .aib externalization
  ```
