use super::emit::staged_flow_edges_path;
use super::facts::{CallFactLite, CfgElementLite, FlowEdgeLite, FlowFactTables};
use super::io::{file_sha256, for_each_jsonl_typed, remove_if_exists, JsonlSink};
use super::occurrence_compact::{load_or_build_occurrence_compact, OccurrenceKeyset};
use super::{
    ProgramGraphDiagnostic, ProgramGraphError, ProgramGraphOutputPaths, ProgramGraphPhaseTiming,
    ProgramGraphQuality, PIPELINE_NAME, REQUIRED_ARTIFACTS,
};
use crate::verified_flow::{
    VerifiedArtifact, VerifiedPipelineManifest, VerifiedPipelineStatus, VerifiedTuPlan,
    VERIFIED_FLOW_SCHEMA_VERSION,
};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::Instant;

pub(super) fn validate_pipeline_manifest(
    manifest: &VerifiedPipelineManifest,
    diagnostics: &mut Vec<ProgramGraphDiagnostic>,
) {
    if manifest.schema_version != VERIFIED_FLOW_SCHEMA_VERSION {
        diagnostics.push(ProgramGraphDiagnostic::error(
            "unsupported_verified_pipeline_schema",
            format!(
                "expected verified pipeline schema_version {}, got {}",
                VERIFIED_FLOW_SCHEMA_VERSION, manifest.schema_version
            ),
        ));
    }
    if manifest.pipeline != PIPELINE_NAME {
        diagnostics.push(ProgramGraphDiagnostic::error(
            "unsupported_pipeline",
            format!(
                "expected pipeline `{PIPELINE_NAME}`, got `{}`",
                manifest.pipeline
            ),
        ));
    }
    if manifest.status != VerifiedPipelineStatus::Succeeded {
        diagnostics.push(ProgramGraphDiagnostic::error(
            "pipeline_not_succeeded",
            "verified pipeline status is not succeeded",
        ));
    }

    match &manifest.verify {
        Some(verify) => {
            if verify.status != "passed" {
                diagnostics.push(ProgramGraphDiagnostic::error(
                    "verify_not_passed",
                    format!("verify.status is `{}`", verify.status),
                ));
            }
            if verify.failed_count != 0 || verify.skipped_count != 0 || verify.diagnostics != 0 {
                diagnostics.push(ProgramGraphDiagnostic::error(
                    "verify_gate_not_clean",
                    format!(
                        "verify counts are failed={} skipped={} diagnostics={}",
                        verify.failed_count, verify.skipped_count, verify.diagnostics
                    ),
                ));
            }
            if !verify.assurance.l0_compile_db_well_formed
                || !verify.assurance.l1_command_sanitized
                || !verify.assurance.l2_syntax_semantic_valid
            {
                diagnostics.push(ProgramGraphDiagnostic::error(
                    "verify_assurance_missing",
                    "verify assurance must include L0, L1, and L2",
                ));
            }
        }
        None => diagnostics.push(ProgramGraphDiagnostic::error(
            "missing_verify_section",
            "verified pipeline manifest has no verify section",
        )),
    }

    match &manifest.flow {
        Some(flow) => {
            if flow.failed_translation_unit_count != 0
                || flow.diagnostic_count != 0
                || flow.diagnostics_jsonl_count != 0
            {
                diagnostics.push(ProgramGraphDiagnostic::error(
                    "flow_gate_not_clean",
                    format!(
                        "flow counts are failed_tu={} diagnostics={} diagnostics_jsonl={}",
                        flow.failed_translation_unit_count,
                        flow.diagnostic_count,
                        flow.diagnostics_jsonl_count
                    ),
                ));
            }
            if flow.synthetic_cfg_count != 0 || flow.flow_edge_null_cfg_binding_count != 0 {
                diagnostics.push(ProgramGraphDiagnostic::error(
                    "flow_cfg_gate_not_clean",
                    format!(
                        "flow cfg counts are synthetic_cfg={} null_cfg_binding={}",
                        flow.synthetic_cfg_count, flow.flow_edge_null_cfg_binding_count
                    ),
                ));
            }
            if flow.flow_edge_missing_tu_id_count != 0
                || flow.flow_edge_missing_evidence_count != 0
                || flow.cfg_element_missing_block_count != 0
            {
                diagnostics.push(ProgramGraphDiagnostic::error(
                    "flow_integrity_gate_not_clean",
                    format!(
                        "flow integrity counts are missing_tu={} missing_evidence={} cfg_element_missing_block={}",
                        flow.flow_edge_missing_tu_id_count,
                        flow.flow_edge_missing_evidence_count,
                        flow.cfg_element_missing_block_count
                    ),
                ));
            }
        }
        None => diagnostics.push(ProgramGraphDiagnostic::error(
            "missing_flow_section",
            "verified pipeline manifest has no flow section",
        )),
    }
}

pub(super) fn validate_artifact_hashes(
    manifest: &VerifiedPipelineManifest,
    input_base: &Path,
    diagnostics: &mut Vec<ProgramGraphDiagnostic>,
) -> Result<BTreeMap<String, PathBuf>, ProgramGraphError> {
    let mut paths = BTreeMap::new();
    for key in REQUIRED_ARTIFACTS {
        let Some(artifact) = manifest.artifacts.get(*key) else {
            diagnostics.push(ProgramGraphDiagnostic::error(
                "missing_artifact",
                format!("manifest is missing required artifact `{key}`"),
            ));
            continue;
        };
        let path = resolve_artifact_path(input_base, artifact);
        match file_sha256(&path) {
            Ok(actual) if actual == artifact.sha256 => {
                paths.insert((*key).to_string(), path);
            }
            Ok(actual) => diagnostics.push(ProgramGraphDiagnostic::error(
                "artifact_hash_mismatch",
                format!(
                    "artifact `{key}` sha256 mismatch: expected {}, got {}",
                    artifact.sha256, actual
                ),
            )),
            Err(error) => diagnostics.push(ProgramGraphDiagnostic::error(
                "artifact_unreadable",
                format!("artifact `{key}` cannot be read: {error}"),
            )),
        }
    }
    Ok(paths)
}

fn resolve_artifact_path(input_base: &Path, artifact: &VerifiedArtifact) -> PathBuf {
    if artifact.path.is_absolute() {
        artifact.path.clone()
    } else {
        input_base.join(&artifact.path)
    }
}

pub(super) fn validate_program_graph_inputs(
    tu_plan: &VerifiedTuPlan,
    facts: &mut FlowFactTables,
    outputs: &ProgramGraphOutputPaths,
    manifest: &VerifiedPipelineManifest,
    phase_timings: &mut Vec<ProgramGraphPhaseTiming>,
    diagnostics: &mut Vec<ProgramGraphDiagnostic>,
) -> Result<ProgramGraphQuality, ProgramGraphError> {
    let mut quality = ProgramGraphQuality::default();
    let phase_started = Instant::now();
    if tu_plan.schema_version != VERIFIED_FLOW_SCHEMA_VERSION {
        diagnostics.push(ProgramGraphDiagnostic::error(
            "unsupported_verified_tu_plan_schema",
            format!(
                "expected verified TU plan schema_version {}, got {}",
                VERIFIED_FLOW_SCHEMA_VERSION, tu_plan.schema_version
            ),
        ));
        quality.diagnostic_count += 1;
    }

    let tu_ids = tu_plan
        .translation_units
        .iter()
        .map(|unit| unit.index as u64)
        .collect::<HashSet<_>>();
    if tu_ids.is_empty() {
        diagnostics.push(ProgramGraphDiagnostic::error(
            "empty_verified_tu_plan",
            "verified TU plan has no translation units",
        ));
        quality.diagnostic_count += 1;
    }

    let mut intern_pool = StringInternPool::default();
    let function_ids = facts
        .functions
        .iter()
        .filter_map(|value| value.function_id.as_deref())
        .map(|id| intern_pool.intern(id))
        .collect::<HashSet<_>>();
    let function_usrs = facts
        .functions
        .iter()
        .filter_map(|value| value.usr.as_deref())
        .map(|usr| intern_pool.intern(usr))
        .collect::<HashSet<_>>();
    let block_ids = facts
        .cfg_blocks
        .iter()
        .filter_map(|value| value.block_id.as_deref())
        .map(|id| intern_pool.intern(id))
        .collect::<HashSet<_>>();

    for value in &facts.functions {
        validate_tu(value.tu_id, "functions", &tu_ids, &mut quality, diagnostics);
        if missing_span(&value.path, &value.range) {
            quality.missing_source_span_count += 1;
            diagnostics.push(ProgramGraphDiagnostic::error(
                "missing_source_span",
                "function fact is missing path or range",
            ));
        }
    }

    for value in &facts.cfg_blocks {
        validate_tu(
            value.tu_id,
            "cfg_blocks",
            &tu_ids,
            &mut quality,
            diagnostics,
        );
        if !value
            .function_id
            .as_deref()
            .is_some_and(|id| function_ids.contains(id))
        {
            quality.unknown_function_ref_count += 1;
            diagnostics.push(ProgramGraphDiagnostic::error(
                "unknown_function_ref",
                "CFG block references an unknown or missing function_id",
            ));
        }
        if missing_span(&value.path, &value.range) {
            quality.missing_source_span_count += 1;
            diagnostics.push(ProgramGraphDiagnostic::error(
                "missing_source_span",
                "cfg_block fact is missing path or range",
            ));
        }
    }

    for value in &facts.cfg_edges {
        validate_tu(value.tu_id, "cfg_edges", &tu_ids, &mut quality, diagnostics);
        if !value
            .function_id
            .as_deref()
            .is_some_and(|id| function_ids.contains(id))
        {
            quality.unknown_function_ref_count += 1;
            diagnostics.push(ProgramGraphDiagnostic::error(
                "unknown_function_ref",
                "CFG edge references an unknown or missing function_id",
            ));
        }
        for (field, id) in [
            ("from_block_id", value.from_block_id.as_deref()),
            ("to_block_id", value.to_block_id.as_deref()),
        ] {
            if !id.is_some_and(|id| block_ids.contains(id)) {
                quality.unknown_block_ref_count += 1;
                diagnostics.push(ProgramGraphDiagnostic::error(
                    "unknown_block_ref",
                    format!("cfg edge references unknown or missing {field}"),
                ));
            }
        }
    }

    let cfg_elements = scan_cfg_elements_for_validation(
        &facts.cfg_elements_path,
        &tu_ids,
        &function_ids,
        &block_ids,
        &mut intern_pool,
        &mut quality,
        diagnostics,
    )?;
    facts.cfg_element_count = cfg_elements.count;
    facts.cfg_element_ids = cfg_elements.ids;
    phase_timings.push(ProgramGraphPhaseTiming::from_elapsed(
        "validate_program_graph_core_inputs",
        phase_started,
    ));

    let phase_started = Instant::now();
    let occurrence_compact = load_or_build_occurrence_compact(
        &outputs.occurrence_compact,
        &facts.symbol_occurrences_path,
        occurrence_compact_derived_from(manifest),
        &tu_ids,
        &function_ids,
        &block_ids,
        &facts.cfg_element_ids,
        &mut quality,
        diagnostics,
    )?;
    facts.occurrence_count = occurrence_compact.occurrence_count;
    facts.occurrence_compact_cache_status = Some(occurrence_compact.cache_status);
    facts.occurrence_compact_manifest = Some(occurrence_compact.manifest_path);
    facts.occurrence_compact_artifacts = occurrence_compact.artifacts;
    phase_timings.push(ProgramGraphPhaseTiming::from_elapsed(
        "load_or_build_occurrence_compact",
        phase_started,
    ));

    let phase_started = Instant::now();
    let flow_scan = scan_flow_edges_for_quality_and_stage(
        &facts.flow_edges_path,
        &staged_flow_edges_path(outputs),
        &tu_ids,
        &block_ids,
        &facts.cfg_element_ids,
        &occurrence_compact.keyset,
        &mut intern_pool,
        &mut quality,
        diagnostics,
    )?;
    facts.flow_edge_count = flow_scan.count;
    facts.staged_flow_edge_count = flow_scan.graph_edge_count;
    facts.symbol_refs = flow_scan.symbol_refs;

    let callsite_scan = scan_call_facts_for_index(
        &facts.call_facts_path,
        &outputs.callsite_index,
        &tu_ids,
        &function_ids,
        &function_usrs,
        &block_ids,
        &facts.cfg_element_ids,
        &occurrence_compact.keyset,
        &mut quality,
        diagnostics,
    )?;
    facts.callsite_count = callsite_scan.count;
    facts.unknown_call_target_count = callsite_scan.unknown_call_target_count;
    facts.unknown_call_target_by_reason = callsite_scan.unknown_call_target_by_reason;

    quality.diagnostic_count = diagnostics.len();
    phase_timings.push(ProgramGraphPhaseTiming::from_elapsed(
        "validate_program_graph_inputs",
        phase_started,
    ));
    Ok(quality)
}

fn occurrence_compact_derived_from(
    manifest: &VerifiedPipelineManifest,
) -> BTreeMap<String, String> {
    [
        "verified_tu_plan",
        "functions",
        "cfg_blocks",
        "cfg_elements",
        "symbol_occurrences",
    ]
    .into_iter()
    .filter_map(|key| {
        manifest
            .artifacts
            .get(key)
            .map(|artifact| (key.to_string(), artifact.sha256.clone()))
    })
    .collect()
}

fn validate_tu(
    tu_id: Option<u64>,
    label: &str,
    tu_ids: &HashSet<u64>,
    quality: &mut ProgramGraphQuality,
    diagnostics: &mut Vec<ProgramGraphDiagnostic>,
) {
    if !tu_id.is_some_and(|tu_id| tu_ids.contains(&tu_id)) {
        quality.orphan_tu_count += 1;
        diagnostics.push(ProgramGraphDiagnostic::error(
            "orphan_tu",
            format!("{label} fact references an unknown or missing tu_id"),
        ));
    }
}

fn missing_span(path: &Option<String>, range: &Option<Value>) -> bool {
    path.as_deref().is_none_or(str::is_empty) || range.is_none()
}

#[derive(Debug, Default)]
pub(super) struct StringInternPool {
    values: HashMap<String, Rc<str>>,
}

impl StringInternPool {
    pub(super) fn intern(&mut self, value: &str) -> Rc<str> {
        if let Some(interned) = self.values.get(value) {
            return Rc::clone(interned);
        }
        let interned: Rc<str> = Rc::from(value);
        self.values.insert(value.to_string(), Rc::clone(&interned));
        interned
    }
}

fn scan_cfg_elements_for_validation(
    path: &Path,
    tu_ids: &HashSet<u64>,
    function_ids: &HashSet<Rc<str>>,
    block_ids: &HashSet<Rc<str>>,
    intern_pool: &mut StringInternPool,
    quality: &mut ProgramGraphQuality,
    diagnostics: &mut Vec<ProgramGraphDiagnostic>,
) -> Result<CfgElementScan, ProgramGraphError> {
    let mut element_ids = HashSet::new();
    let mut count = 0;
    for_each_jsonl_typed(path, |element: CfgElementLite| {
        count += 1;
        validate_tu(element.tu_id, "cfg_elements", tu_ids, quality, diagnostics);
        if !element
            .function_id
            .as_deref()
            .is_some_and(|id| function_ids.contains(id))
        {
            quality.unknown_function_ref_count += 1;
            diagnostics.push(ProgramGraphDiagnostic::error(
                "unknown_function_ref",
                "CFG element references an unknown or missing function_id",
            ));
        }
        if !element
            .block_id
            .as_deref()
            .is_some_and(|id| block_ids.contains(id))
        {
            quality.unknown_block_ref_count += 1;
            diagnostics.push(ProgramGraphDiagnostic::error(
                "unknown_block_ref",
                "cfg element references an unknown or missing block_id",
            ));
        }
        if missing_span(&element.path, &element.range) {
            quality.missing_source_span_count += 1;
            diagnostics.push(ProgramGraphDiagnostic::error(
                "missing_source_span",
                "cfg_element fact is missing path or range",
            ));
        }
        if let Some(element_id) = element.element_id {
            element_ids.insert(intern_pool.intern(&element_id));
        }
        Ok(())
    })?;
    Ok(CfgElementScan {
        ids: element_ids,
        count,
    })
}

struct CfgElementScan {
    ids: HashSet<Rc<str>>,
    count: usize,
}

fn scan_flow_edges_for_quality_and_stage(
    path: &Path,
    staged_edges_path: &Path,
    tu_ids: &HashSet<u64>,
    block_ids: &HashSet<Rc<str>>,
    element_ids: &HashSet<Rc<str>>,
    occurrence_ids: &OccurrenceKeyset,
    intern_pool: &mut StringInternPool,
    quality: &mut ProgramGraphQuality,
    diagnostics: &mut Vec<ProgramGraphDiagnostic>,
) -> Result<FlowEdgeScan, ProgramGraphError> {
    remove_if_exists(staged_edges_path)?;
    let mut staged_edges = JsonlSink::create(staged_edges_path)?;
    let mut symbol_refs = BTreeSet::new();
    let mut count = 0;
    for_each_jsonl_typed(path, |value: FlowEdgeLite| {
        count += 1;
        validate_tu(value.tu_id, "flow_edges", tu_ids, quality, diagnostics);
        match value.cfg_block_id.as_deref() {
            Some(id) if block_ids.contains(id) => {}
            Some(_) => {
                quality.unknown_block_ref_count += 1;
                diagnostics.push(ProgramGraphDiagnostic::error(
                    "unknown_block_ref",
                    "flow edge cfg_block_id is not present in cfg_blocks",
                ));
            }
            None => {
                quality.orphan_cfg_binding_count += 1;
                diagnostics.push(ProgramGraphDiagnostic::error(
                    "orphan_cfg_binding",
                    "flow edge is missing cfg_block_id",
                ));
            }
        }
        match value.cfg_element_id.as_deref() {
            Some(id) if element_ids.contains(id) => {}
            Some(_) => {
                quality.unknown_element_ref_count += 1;
                diagnostics.push(ProgramGraphDiagnostic::error(
                    "unknown_element_ref",
                    "flow edge cfg_element_id is not present in cfg_elements",
                ));
            }
            None => {
                quality.orphan_cfg_binding_count += 1;
                diagnostics.push(ProgramGraphDiagnostic::error(
                    "orphan_cfg_binding",
                    "flow edge is missing cfg_element_id",
                ));
            }
        }
        if missing_span(&value.evidence_path, &value.evidence_range) {
            quality.missing_source_span_count += 1;
            diagnostics.push(ProgramGraphDiagnostic::error(
                "missing_source_span",
                "flow edge is missing evidence_path or evidence_range",
            ));
        }

        let Some(edge_id) = value.edge_id.as_deref() else {
            return Ok(());
        };
        let Some(from_occurrence_id) = value.from_occurrence_id.as_deref() else {
            return Ok(());
        };
        let Some(to_occurrence_id) = value.to_occurrence_id.as_deref() else {
            return Ok(());
        };
        for (field, occurrence_id) in [
            ("from_occurrence_id", from_occurrence_id),
            ("to_occurrence_id", to_occurrence_id),
        ] {
            if !occurrence_ids.contains_occurrence_id(occurrence_id) {
                quality.missing_flow_endpoint_occurrence_count += 1;
                diagnostics.push(ProgramGraphDiagnostic::error(
                    "missing_flow_endpoint_occurrence",
                    format!("flow edge {field} is not present in symbol_occurrences"),
                ));
            }
        }
        symbol_refs.insert(intern_pool.intern(from_occurrence_id));
        symbol_refs.insert(intern_pool.intern(to_occurrence_id));
        staged_edges.push(json!({
            "edge_id": format!("flow:{edge_id}"),
            "kind": "flow",
            "flow_kind": value.kind,
            "from": format!("symbol:{from_occurrence_id}"),
            "to": format!("symbol:{to_occurrence_id}"),
            "tu_id": value.tu_id,
            "evidence_path": value.evidence_path,
            "evidence_range": value.evidence_range,
            "confidence": value.confidence,
            "call_id": value.call_id,
            "summary_id": value.summary_id,
            "cfg_block_id": value.cfg_block_id,
            "cfg_element_id": value.cfg_element_id,
        }));
        Ok(())
    })?;
    let graph_edge_count = staged_edges.finish()?;
    Ok(FlowEdgeScan {
        count,
        graph_edge_count,
        symbol_refs,
    })
}

struct FlowEdgeScan {
    count: usize,
    graph_edge_count: usize,
    symbol_refs: BTreeSet<Rc<str>>,
}

fn scan_call_facts_for_index(
    path: &Path,
    callsite_index_path: &Path,
    tu_ids: &HashSet<u64>,
    function_ids: &HashSet<Rc<str>>,
    function_usrs: &HashSet<Rc<str>>,
    block_ids: &HashSet<Rc<str>>,
    element_ids: &HashSet<Rc<str>>,
    occurrence_ids: &OccurrenceKeyset,
    quality: &mut ProgramGraphQuality,
    diagnostics: &mut Vec<ProgramGraphDiagnostic>,
) -> Result<CallsiteScan, ProgramGraphError> {
    remove_if_exists(callsite_index_path)?;
    let mut callsite_index = JsonlSink::create(callsite_index_path)?;
    let mut count = 0;
    let mut unknown_call_target_count = 0;
    let mut unknown_call_target_by_reason = BTreeMap::<String, usize>::new();
    for_each_jsonl_typed(path, |value: CallFactLite| {
        count += 1;
        validate_tu(value.tu_id, "call_facts", tu_ids, quality, diagnostics);
        validate_function_ref(
            value.enclosing_function_id.as_deref(),
            "call fact enclosing_function_id is unknown or missing",
            function_ids,
            quality,
            diagnostics,
        );
        validate_cfg_binding(
            value.cfg_block_id.as_deref(),
            value.cfg_element_id.as_deref(),
            "call fact",
            block_ids,
            element_ids,
            quality,
            diagnostics,
        );
        if missing_span(&value.path, &value.range) {
            quality.missing_source_span_count += 1;
            diagnostics.push(ProgramGraphDiagnostic::error(
                "missing_source_span",
                "call fact is missing path or range",
            ));
        }
        for occurrence_id in &value.argument_occurrence_ids {
            if !occurrence_ids.contains_occurrence_id(occurrence_id.as_str()) {
                quality.missing_call_argument_occurrence_count += 1;
                diagnostics.push(ProgramGraphDiagnostic::error(
                    "missing_call_argument_occurrence",
                    "call fact argument_occurrence_id is not present in symbol_occurrences",
                ));
            }
        }

        let (callee_resolution, callee_resolution_reason) = if value
            .callee_usr
            .as_deref()
            .is_some_and(|usr| function_usrs.contains(usr))
        {
            ("direct", "direct")
        } else {
            unknown_call_target_count += 1;
            let reason = unknown_call_target_reason(
                value.callee_usr.as_deref(),
                value.callee_name.as_deref(),
            );
            *unknown_call_target_by_reason
                .entry(reason.to_string())
                .or_insert(0) += 1;
            ("unknown", reason)
        };

        let Some(callsite_id) = value.call_id.as_deref() else {
            diagnostics.push(ProgramGraphDiagnostic::error(
                "missing_callsite_id",
                "call fact is missing call_id",
            ));
            return Ok(());
        };
        callsite_index.push(json!({
            "callsite_id": callsite_id,
            "tu_id": value.tu_id,
            "callee_usr": value.callee_usr,
            "callee_name": value.callee_name,
            "caller_function_id": value.enclosing_function_id,
            "argument_occurrence_ids": value.argument_occurrence_ids,
            "path": value.path,
            "relative_path": value.relative_path,
            "range": value.range,
            "cfg_block_id": value.cfg_block_id,
            "cfg_element_id": value.cfg_element_id,
            "confidence": value.confidence,
            "collector": value.collector,
            "collection_status": value.collection_status,
            "callee_resolution": callee_resolution,
            "callee_resolution_reason": callee_resolution_reason,
        }));
        Ok(())
    })?;
    callsite_index.finish()?;
    Ok(CallsiteScan {
        count,
        unknown_call_target_count,
        unknown_call_target_by_reason,
    })
}

struct CallsiteScan {
    count: usize,
    unknown_call_target_count: usize,
    unknown_call_target_by_reason: BTreeMap<String, usize>,
}

fn unknown_call_target_reason(callee_usr: Option<&str>, callee_name: Option<&str>) -> &'static str {
    if callee_usr.is_none() {
        return "missing_callee_usr";
    }
    let name = callee_name.unwrap_or_default();
    if name.contains("__builtin") || name.contains("intrinsic") {
        return "builtin_or_intrinsic";
    }
    if name.contains("std::") || name.contains('<') || name.contains("operator new") {
        return "stdlib_or_template_like";
    }
    "external_or_unindexed"
}

fn validate_function_ref(
    function_id: Option<&str>,
    message: &str,
    function_ids: &HashSet<Rc<str>>,
    quality: &mut ProgramGraphQuality,
    diagnostics: &mut Vec<ProgramGraphDiagnostic>,
) {
    if !function_id.is_some_and(|id| function_ids.contains(id)) {
        quality.unknown_function_ref_count += 1;
        diagnostics.push(ProgramGraphDiagnostic::error(
            "unknown_function_ref",
            message,
        ));
    }
}

fn validate_cfg_binding(
    block_id: Option<&str>,
    element_id: Option<&str>,
    label: &str,
    block_ids: &HashSet<Rc<str>>,
    element_ids: &HashSet<Rc<str>>,
    quality: &mut ProgramGraphQuality,
    diagnostics: &mut Vec<ProgramGraphDiagnostic>,
) {
    match block_id {
        Some(id) if block_ids.contains(id) => {}
        Some(_) => {
            quality.unknown_block_ref_count += 1;
            diagnostics.push(ProgramGraphDiagnostic::error(
                "unknown_block_ref",
                format!("{label} cfg_block_id is not present in cfg_blocks"),
            ));
        }
        None => {
            quality.orphan_cfg_binding_count += 1;
            diagnostics.push(ProgramGraphDiagnostic::error(
                "orphan_cfg_binding",
                format!("{label} is missing cfg_block_id"),
            ));
        }
    }
    match element_id {
        Some(id) if element_ids.contains(id) => {}
        Some(_) => {
            quality.unknown_element_ref_count += 1;
            diagnostics.push(ProgramGraphDiagnostic::error(
                "unknown_element_ref",
                format!("{label} cfg_element_id is not present in cfg_elements"),
            ));
        }
        None => {
            quality.orphan_cfg_binding_count += 1;
            diagnostics.push(ProgramGraphDiagnostic::error(
                "orphan_cfg_binding",
                format!("{label} is missing cfg_element_id"),
            ));
        }
    }
}
