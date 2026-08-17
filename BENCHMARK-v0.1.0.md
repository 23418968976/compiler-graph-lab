# Flow Correctness Benchmark — v0.1.0

> Benchmark version: **v0.1.0**  
> Verified: **2026-08-17**  
> Benchmark suite: **2.0.0**  
> Benchmark schema: **2**  
> Flow Facts schema: **4**

## Result

The v0.1.0 benchmark contains 26 human-reviewed C/C++ ground-truth cases. All cases are core cases and all were scorable with the real Clang CFG collector.

| Metric | v0.1.0 result |
|---|---:|
| Cases | 26 |
| Scorable | 26 / 26 |
| Core cases | 26 |
| Strict case pass | 23 / 26 (88.46%) |
| Adjusted case pass | 26 / 26 (100%) |
| Summary check pass rate | 100% |
| Call check pass rate | 100% |

### Edge metrics

| Scoring mode | TP | FP | FN | Precision | Recall | F1 | Jaccard |
|---|---:|---:|---:|---:|---:|---:|---:|
| Strict | 37 | 5 | 0 | 88.095% | 100% | 93.671% | 88.095% |
| Adjusted | 37 | 0 | 0 | 100% | 100% | 100% | 100% |

Traditional classification accuracy is intentionally not reported. The benchmark does not define a finite and meaningful universe of true-negative flow edges, so an accuracy denominator would be arbitrary and misleading.

## Scoring interpretation

- **Required edges** are human-reviewed flows that must be emitted.
- **Allowed edges** are explicitly justified conservative projections. They remain false positives under strict scoring but are excluded from adjusted false positives.
- **Forbidden edges** must not be emitted.
- **Strict scoring** compares emitted edges directly with required ground truth.
- **Adjusted scoring** additionally accepts only the explicitly enumerated allowed projections.

Adjusted 100% means that v0.1.0 satisfies the declared oracle for these 26 cases. It does not mean that arbitrary C++ programs are fully or precisely solved.

## Coverage

The suite covers:

- non-address-taken local variables and parameters;
- branches and loops;
- fields and references;
- simple and flow-sensitive pointer aliases;
- arrays with constant and unknown indices;
- heap allocation sites and globals;
- cross-function flow and recursion;
- function summaries and write effects;
- indirect function calls;
- virtual receiver and override dependencies;
- returned-pointer alias propagation;
- open-world and closed-program call-resolution behavior.

## v0.1.0 call and alias capability cases

Nine core cases specifically validate the capabilities repaired or expanded for v0.1.0:

| Case | Expected property |
|---|---|
| `challenge-indirect-call` | Complete singleton function-pointer target |
| `challenge-indirect-branch` | Complete two-target branch join |
| `challenge-indirect-unknown` | External function pointer remains incomplete/unknown |
| `challenge-virtual-call` | Receiver and explicit-argument dependencies remain separate |
| `challenge-virtual-overrides` | Closed-program override closure joins all concrete targets |
| `challenge-virtual-open-world` | Known virtual targets coexist with an unknown open-world boundary |
| `challenge-returned-pointer` | Callee return points-to maps to the caller location |
| `challenge-returned-pointer-nested` | Points-to propagates through nested wrappers |
| `challenge-returned-pointer-branch` | Exact data dependencies coexist with points-to uncertainty |

All nine cases pass their strict, adjusted, summary, and call-resolution oracles.

## Remaining strict projections

The five strict false positives are retained deliberately rather than hidden by changing ground truth:

1. one parent `IfStmt` control projection;
2. one parent `WhileStmt` control projection;
3. one loop-initializer may-reaching-loop-read projection;
4. two unknown-array-index weak-join projections.

They are explicitly listed as allowed conservative edges, which is why adjusted FP is zero while strict FP remains five.

## Determinism

Two complete v0.1.0 runs produced identical normalized semantic output:

```text
run A: 08b195ce5ea0ab3199d0cad2e8b420b5c002451315948022a6dd64d8b9b96acf
run B: 08b195ce5ea0ab3199d0cad2e8b420b5c002451315948022a6dd64d8b9b96acf
semantic differences: 0
```

Raw reports can differ in elapsed time and output-root paths. Call IDs, candidate targets, summaries, resolutions, and metrics matched.

## Validation

Validation completed for v0.1.0:

- Rust test suite: **133 passed, 0 failed, 1 ignored**;
- explicitly executed ignored true-CFG benchmark: **1 passed**;
- real 26-case Clang 15 benchmark: **26/26 scorable**;
- WSL Clang Tooling collector build: passed;
- `cargo fmt --all -- --check`: passed;
- `cargo clippy --all-targets --all-features`: successful exit;
- normalized two-run determinism check: semantic difference count **0**.

The remaining ignored test is the expensive true-CFG benchmark entry, which was also run explicitly for this release result.

## Analysis contract

The general analyzer defaults to open-world reasoning. This benchmark declares `closed_program` by default, with the compile database defining the analyzed program universe; the dedicated open-world virtual case overrides that setting.

A high-confidence resolved call requires machine-verifiable evidence:

- the target set is complete under the declared analysis world;
- all candidate targets are type-compatible;
- all candidate summaries exist and are non-unknown;
- receiver and explicit arguments are mapped separately;
- returned points-to has no unknown component when exact aliasing is claimed;
- call binding has no fallback reason.

Unresolved or unsupported behavior remains incomplete/unknown. `FlowConfidence` continues to represent provenance and is not relabeled to make results appear stronger.

## Known boundaries

v0.1.0 is a controlled research milestone, not a blanket production-precision claim for arbitrary C++. Important boundaries include:

- pointer arithmetic;
- placement `new` and `realloc`;
- union overlap and type-punning;
- escaped heap objects;
- member pointers and insufficiently tested lambda/coroutine/template variants;
- exceptions and destructor-sensitive flow;
- dynamic plugins and DSOs;
- incomplete compile databases;
- virtual target closure not pruned by exact receiver dynamic type;
- may-flow rather than path-sensitive analysis.

Use closed-program results only when the compile database and analyzed program universe are actually complete.

## Reproduction

The benchmark source and oracle are under:

```text
benchmarks/flow-correctness/
```

The full true-CFG integration test is intentionally ignored by the default test run and must be invoked explicitly:

```bash
cargo test --test true_cfg_accuracy flow_correctness_suite_runs_with_true_cfg -- --ignored --exact
```

It requires the Clang 15 WSL sidecar to be built first. Build products are not committed as benchmark evidence; the ground-truth suite and this versioned result are the repository artifacts.
