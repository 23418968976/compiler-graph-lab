# Oracle schema

## Suite

`benchmarks/flow-correctness/suite.json` contains:

- `schema_version`: currently `2`.
- `suite_id` and `suite_version`.
- `required_clang_major`: collector major required for comparable CFG output.
- `analysis_world`: `open_world` by default; use `closed_program` only when the complete compile database defines the analyzed program universe.
- `cases`: deterministic relative paths to case manifests.

## Case identity and compilation

Each case declares `id`, `title`, `category`, `tier`, `language`, `standard`, `sources`, and optional `compile_args`.

Use `tier: core` for behavior the current analyzer claims to support. Use `tier: challenge` for valuable semantics known to be incomplete. Keep challenge truth semantic rather than changing it to describe current output.

## Anchors

Place a marker directly before the expected Clang range start:

```cpp
/*@flow:x_def*/ int x = input;
return /*@flow:x_read*/ x;
```

An anchor selects the marker offset plus exact properties:

```json
{
  "id": "x_read",
  "file": "case.cc",
  "target_name": "x",
  "role": "read",
  "confidence": "compiler_ast",
  "statement_kind": "stmt:DeclRefExpr"
}
```

When one token has several occurrences, reuse a marker:

```json
{
  "id": "x_parent_projection",
  "marker": "x_read",
  "file": "case.cc",
  "target_name": "x",
  "role": "read",
  "statement_kind": "terminator:IfStmt"
}
```

Available discriminator fields are `access_path`, `confidence`, `enclosing_function`, and `statement_kind`. Zero or multiple matches make the case unscorable.

## Closed edge scope

`scope.source_files`, `edge_kinds`, and `confidences` define the complete prediction universe for a case. Both endpoints must belong to a scoped source file. Summary-only cases may leave kinds and confidences empty.

An edge oracle references anchor IDs:

```json
{
  "id": "latest-definition-reaches-return",
  "expect": "required",
  "kind": "def_use",
  "confidence": "cfg_reaching_definition",
  "from": "x_def",
  "to": "x_read"
}
```

`allowed` and `forbidden` entries require `rationale`. An allowed edge is still an FP in strict scoring and is excluded only in adjusted scoring.

## Summary oracle

Select a function by exact qualified name and relative source file. Compare dependencies and write effects as sets:

```json
{
  "id": "identity-summary",
  "function": "identity",
  "source_file": "case.cc",
  "parameter_count": 1,
  "return_dependencies": ["param:0"],
  "write_effects": [],
  "unknown": false,
  "recursive": false
}
```

A write effect contains `location` and `dependencies`. Common locations include `param_pointee:0`; global locations contain compiler USRs and should be tested through a dedicated edge oracle unless an exact stable location is available.

Pointer-return summaries may additionally declare `return_points_to` and `return_points_to_unknown`. Keep these separate from `return_dependencies`: data dependence on a pointer does not prove alias identity.

## Call resolution checks

Use `calls` to prove that a summary result is backed by an exact call binding rather than a relabeled confidence:

- `enclosing_function` must select exactly one call in the case.
- `dispatch_kind` distinguishes direct, function-pointer, virtual, and qualified-member calls.
- `candidate_functions` is the exact may-target set using qualified names.
- `target_set_complete` is true only when the selected analysis world proves closure.
- `receiver_present` and `result_present` verify separate receiver/result channels.
- Omit `fallback_reason` to require no fallback; name it explicitly for conservative negative cases.

A case may override the suite `analysis_world`. Open-world virtual calls must remain incomplete even when one known implementation exists.

## CFG checks

Use `required_statement_kinds` and `minimum_block_count` only for stable structural claims. All benchmark runs already reject synthetic CFG, broken successor endpoints, invalid element bindings, failed TUs, diagnostics, and manifest count mismatches.

## Scoring formulas

For required set `R`, allowed set `A`, and observations `O`:

- `TP = |O ∩ R|`
- strict `FP = |O - R|`
- adjusted `FP = |O - (R ∪ A)|`
- `FN = |R - O|`
- `precision = TP / (TP + FP)`
- `recall = TP / (TP + FN)`
- `edge_jaccard = TP / (TP + FP + FN)`

A zero denominator is `null`, not an invented perfect score.
