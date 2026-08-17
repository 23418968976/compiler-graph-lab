---
name: flow-ground-truth
description: This skill should be used when the user asks to "add a flow ground-truth case", "扩大真值测试集", "评估 def-use 正确率", "补 pointer alias benchmark", "add a C/C++ correctness benchmark", or needs to extend and score compiler-graph-lab flow analysis without fitting the oracle to current output.
allowed-tools: Read, Glob, Grep, Write, Edit, Bash
---

# Flow Ground Truth

Create small, auditable C/C++ ground-truth cases for `benchmarks/flow-correctness` and evaluate them with the true Clang CFG collector.

## Authoring workflow

1. Read `benchmarks/flow-correctness/suite.json` and the latest benchmark report when one exists.
2. Select one uncovered semantic claim. Keep a case normally below 25 lines and avoid unrelated language features.
3. Copy the templates in `assets/` into `cases/<category>/<case-id>/`.
4. Derive the oracle from C/C++ semantics before running the analyzer. Record required, allowed, and forbidden edges independently of current output.
5. Place `/*@flow:<anchor-id>*/` immediately before the token whose Clang occurrence range should begin there.
6. Use a second anchor with `marker` when one token has multiple roles or CFG projections. Disambiguate with exact role, confidence, access path, enclosing function, or statement kind.
7. Declare a closed scope. Every emitted edge in that source/kind/confidence scope must be required, explicitly allowed, or counted as a false positive.
8. Add the case manifest path to `suite.json` in deterministic category order.
9. Validate structure before invoking Clang:

```bash
cargo run --bin compiler-graph-lab -- validate-flow-benchmark --suite benchmarks/flow-correctness/suite.json
```

10. Run the new case with the true CFG collector. In Git Bash, prevent `/mnt/...` argument rewriting:

```bash
MSYS2_ARG_CONV_EXCL='*' cargo run --bin compiler-graph-lab -- run-flow-benchmark --suite benchmarks/flow-correctness/suite.json --out target/flow-benchmark --tool-runner wsl --wsl-tool-path '/mnt/c/path/to/compiler-graph-lab/target/wsl/clang-flow-dump-clang-tooling' --case CASE_ID
```

11. Review every mismatch against language semantics. Correct an oracle only when the original reasoning was wrong or incomplete; never weaken truth merely to make the analyzer pass.
12. Run the complete suite after the targeted case is stable.

## Oracle policy

- Mark semantically necessary edges `required`.
- Mark intentionally conservative or duplicate parent-AST projections `allowed` and provide a concrete rationale.
- Mark important impossible edges `forbidden` and explain the violated invariant.
- Keep challenge cases that expose real unsupported behavior. Do not rewrite them to encode the current limitation as truth.
- Avoid undefined behavior, unspecified evaluation order, uninitialized reads, implementation-defined type punning, or optimizer-dependent claims unless that behavior is the explicit subject.
- Treat an unscorable case as a benchmark defect or invalid collector run, never as zero accuracy.

## Interpreting scores

Use both tracks:

- **Strict** counts every observed non-required edge, including allowed conservative edges, as FP.
- **Adjusted** excludes explicitly allowed conservative edges from FP.

Report precision, recall, F1, and `edge_jaccard`. Do not report traditional accuracy because the set of true-negative program edges is not finite.

Read `references/oracle-schema.md` before adding a new category, summary oracle, or multi-role anchor.
