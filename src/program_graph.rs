use crate::verified_flow::{VerifiedPipelineManifest, VerifiedTuPlan};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

mod emit;
mod facts;
mod integrity;
mod io;
mod occurrence_compact;
mod validation;

use emit::{staged_flow_edges_path, write_graph_files};
use facts::FlowFactTables;
use integrity::write_program_graph_integrity;
use io::{
    file_sha256, output_file_stats, read_json, remove_if_exists, write_json_pretty, write_jsonl,
};
use validation::{
    validate_artifact_hashes, validate_pipeline_manifest, validate_program_graph_inputs,
};

pub const PROGRAM_GRAPH_SCHEMA_VERSION: u32 = 1;

const PIPELINE_NAME: &str = "verified-dump-flow-facts";
const REQUIRED_ARTIFACTS: &[&str] = &[
    "verify_report",
    "verified_tu_plan",
    "verified_compile_commands",
    "flow_manifest",
    "functions",
    "cfg_blocks",
    "cfg_edges",
    "cfg_elements",
    "symbol_occurrences",
    "var_accesses",
    "call_facts",
    "flow_edges",
    "flow_diagnostics",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramGraphRequest {
    pub verified_pipeline_manifest: PathBuf,
    pub out_dir: PathBuf,
}

pub fn build_program_graph(
    request: &ProgramGraphRequest,
) -> Result<ProgramGraphOutput, ProgramGraphError> {
    let mut phase_timings = Vec::new();
    fs::create_dir_all(&request.out_dir).map_err(|source| ProgramGraphError::Io {
        path: request.out_dir.clone(),
        source,
    })?;
    let outputs = ProgramGraphOutputPaths::under(&request.out_dir);
    remove_if_exists(&legacy_occurrence_index_path(&outputs))?;

    let phase_started = Instant::now();
    let input_manifest_sha256 = file_sha256(&request.verified_pipeline_manifest)?;
    let input_base = request
        .verified_pipeline_manifest
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();

    let manifest = read_json::<VerifiedPipelineManifest>(&request.verified_pipeline_manifest)?;
    phase_timings.push(ProgramGraphPhaseTiming::from_elapsed(
        "read_verified_pipeline_manifest",
        phase_started,
    ));

    let phase_started = Instant::now();
    let mut diagnostics = Vec::new();
    validate_pipeline_manifest(&manifest, &mut diagnostics);
    let artifact_paths = validate_artifact_hashes(&manifest, &input_base, &mut diagnostics)?;
    phase_timings.push(ProgramGraphPhaseTiming::from_elapsed(
        "validate_verified_artifacts",
        phase_started,
    ));

    let phase_started = Instant::now();
    let tu_plan = artifact_paths
        .get("verified_tu_plan")
        .map(|path| read_json::<VerifiedTuPlan>(path))
        .transpose()?;
    phase_timings.push(ProgramGraphPhaseTiming::from_elapsed(
        "read_verified_tu_plan",
        phase_started,
    ));
    let Some(tu_plan) = tu_plan else {
        diagnostics.push(ProgramGraphDiagnostic::error(
            "missing_verified_tu_plan",
            "manifest did not provide a verified_tu_plan artifact",
        ));
        return write_failed_graph(
            request,
            &outputs,
            &input_manifest_sha256,
            None,
            None,
            phase_timings,
            diagnostics,
        );
    };

    if !diagnostics.is_empty() {
        return write_failed_graph(
            request,
            &outputs,
            &input_manifest_sha256,
            artifact_hash(&manifest, "verified_tu_plan"),
            artifact_hash(&manifest, "flow_manifest"),
            phase_timings,
            diagnostics,
        );
    }

    let phase_started = Instant::now();
    let mut facts = FlowFactTables::read_from_artifacts(&artifact_paths)?;
    phase_timings.push(ProgramGraphPhaseTiming::from_elapsed(
        "load_retained_facts",
        phase_started,
    ));

    let quality = validate_program_graph_inputs(
        &tu_plan,
        &mut facts,
        &outputs,
        &manifest,
        &mut phase_timings,
        &mut diagnostics,
    )?;

    if !diagnostics.is_empty() {
        remove_if_exists(&staged_flow_edges_path(&outputs))?;
        remove_if_exists(&outputs.callsite_index)?;
        remove_if_exists(&legacy_occurrence_index_path(&outputs))?;
        return write_failed_graph(
            request,
            &outputs,
            &input_manifest_sha256,
            artifact_hash(&manifest, "verified_tu_plan"),
            artifact_hash(&manifest, "flow_manifest"),
            phase_timings,
            diagnostics,
        );
    }

    let phase_started = Instant::now();
    let counts = write_graph_files(&outputs, &tu_plan, &mut facts)?;
    phase_timings.push(ProgramGraphPhaseTiming::from_elapsed(
        "write_graph_artifacts",
        phase_started,
    ));

    let phase_started = Instant::now();
    let integrity = write_program_graph_integrity(&outputs, &tu_plan, &facts, counts)?;
    phase_timings.push(ProgramGraphPhaseTiming::from_elapsed(
        "write_program_graph_integrity",
        phase_started,
    ));

    if integrity.summary.blocking_defect_count > 0 {
        diagnostics.push(ProgramGraphDiagnostic::error(
            "program_graph_integrity_blocking_defects",
            format!(
                "program graph integrity found {} blocking defects",
                integrity.summary.blocking_defect_count
            ),
        ));
        return write_integrity_failed_graph(
            request,
            &outputs,
            &input_manifest_sha256,
            artifact_hash(&manifest, "verified_tu_plan"),
            artifact_hash(&manifest, "flow_manifest"),
            &tu_plan,
            &facts,
            counts,
            integrity,
            quality,
            phase_timings,
            diagnostics,
        );
    }

    let phase_started = Instant::now();
    write_jsonl(&outputs.diagnostics, &Vec::<Value>::new())?;
    phase_timings.push(ProgramGraphPhaseTiming::from_elapsed(
        "write_diagnostics",
        phase_started,
    ));
    let output_stats = output_file_stats(&outputs)?;
    let graph_manifest = ProgramGraphManifest {
        schema_version: PROGRAM_GRAPH_SCHEMA_VERSION,
        graph_type: "compiler_verified_program_graph".to_string(),
        status: ProgramGraphStatus::Succeeded,
        failure_reason: None,
        input_verified_pipeline_manifest: request.verified_pipeline_manifest.clone(),
        input_verified_pipeline_manifest_sha256: input_manifest_sha256,
        input_verified_tu_plan_sha256: artifact_hash(&manifest, "verified_tu_plan"),
        input_flow_manifest_sha256: artifact_hash(&manifest, "flow_manifest"),
        outputs: outputs.clone(),
        tu_count: tu_plan.translation_units.len(),
        function_count: facts.functions.len(),
        cfg_block_count: facts.cfg_blocks.len(),
        cfg_edge_count: facts.cfg_edges.len(),
        cfg_element_count: facts.cfg_element_count,
        occurrence_count: facts.occurrence_count,
        occurrence_compact_cache_status: facts.occurrence_compact_cache_status,
        occurrence_compact_manifest: facts.occurrence_compact_manifest.clone(),
        occurrence_compact_artifacts: facts.occurrence_compact_artifacts.clone(),
        callsite_count: facts.callsite_count,
        unknown_call_target_count: facts.unknown_call_target_count,
        unknown_call_target_by_reason: facts.unknown_call_target_by_reason.clone(),
        missing_flow_endpoint_occurrence_count: quality.missing_flow_endpoint_occurrence_count,
        missing_call_argument_occurrence_count: quality.missing_call_argument_occurrence_count,
        symbol_count: facts.symbol_count(),
        flow_edge_count: facts.flow_edge_count,
        node_count: counts.node_count,
        edge_count: counts.edge_count,
        integrity_report: Some(outputs.integrity.clone()),
        integrity_status: Some(integrity.status),
        blocking_defect_count: integrity.summary.blocking_defect_count,
        unanchored_component_count: integrity.summary.unanchored_component_count,
        boundary_candidate_count: integrity.summary.boundary_candidate_count,
        callee_boundary_candidate_by_reason: integrity
            .summary
            .callee_boundary_candidate_by_reason
            .clone(),
        integrity: Some(integrity.summary),
        quality,
        phase_timings,
        artifact_bytes: output_stats.bytes,
        artifact_sha256: output_stats.sha256,
        row_counts: output_stats.rows,
        derived_indexes: derived_indexes(&outputs),
    };
    write_json_pretty(&outputs.manifest, &graph_manifest)?;

    Ok(ProgramGraphOutput {
        manifest: graph_manifest,
        outputs,
    })
}

#[allow(clippy::too_many_arguments)]
fn write_integrity_failed_graph(
    request: &ProgramGraphRequest,
    outputs: &ProgramGraphOutputPaths,
    input_manifest_sha256: &str,
    input_verified_tu_plan_sha256: Option<String>,
    input_flow_manifest_sha256: Option<String>,
    tu_plan: &VerifiedTuPlan,
    facts: &FlowFactTables,
    counts: GraphCounts,
    integrity: ProgramGraphIntegrityOutput,
    mut quality: ProgramGraphQuality,
    mut phase_timings: Vec<ProgramGraphPhaseTiming>,
    diagnostics: Vec<ProgramGraphDiagnostic>,
) -> Result<ProgramGraphOutput, ProgramGraphError> {
    let phase_started = Instant::now();
    write_jsonl(
        &outputs.diagnostics,
        &diagnostics
            .iter()
            .map(|diagnostic| serde_json::to_value(diagnostic))
            .collect::<Result<Vec<_>, _>>()
            .map_err(ProgramGraphError::JsonValue)?,
    )?;
    phase_timings.push(ProgramGraphPhaseTiming::from_elapsed(
        "write_diagnostics",
        phase_started,
    ));
    quality.diagnostic_count = diagnostics.len();
    let output_stats = output_file_stats(outputs)?;
    let manifest = ProgramGraphManifest {
        schema_version: PROGRAM_GRAPH_SCHEMA_VERSION,
        graph_type: "compiler_verified_program_graph".to_string(),
        status: ProgramGraphStatus::Failed,
        failure_reason: diagnostics
            .first()
            .map(|diagnostic| diagnostic.message.clone()),
        input_verified_pipeline_manifest: request.verified_pipeline_manifest.clone(),
        input_verified_pipeline_manifest_sha256: input_manifest_sha256.to_string(),
        input_verified_tu_plan_sha256,
        input_flow_manifest_sha256,
        outputs: outputs.clone(),
        tu_count: tu_plan.translation_units.len(),
        function_count: facts.functions.len(),
        cfg_block_count: facts.cfg_blocks.len(),
        cfg_edge_count: facts.cfg_edges.len(),
        cfg_element_count: facts.cfg_element_count,
        occurrence_count: facts.occurrence_count,
        occurrence_compact_cache_status: facts.occurrence_compact_cache_status,
        occurrence_compact_manifest: facts.occurrence_compact_manifest.clone(),
        occurrence_compact_artifacts: facts.occurrence_compact_artifacts.clone(),
        callsite_count: facts.callsite_count,
        unknown_call_target_count: facts.unknown_call_target_count,
        unknown_call_target_by_reason: facts.unknown_call_target_by_reason.clone(),
        missing_flow_endpoint_occurrence_count: quality.missing_flow_endpoint_occurrence_count,
        missing_call_argument_occurrence_count: quality.missing_call_argument_occurrence_count,
        symbol_count: facts.symbol_count(),
        flow_edge_count: facts.flow_edge_count,
        node_count: counts.node_count,
        edge_count: counts.edge_count,
        integrity_report: Some(outputs.integrity.clone()),
        integrity_status: Some(integrity.status),
        blocking_defect_count: integrity.summary.blocking_defect_count,
        unanchored_component_count: integrity.summary.unanchored_component_count,
        boundary_candidate_count: integrity.summary.boundary_candidate_count,
        callee_boundary_candidate_by_reason: integrity
            .summary
            .callee_boundary_candidate_by_reason
            .clone(),
        integrity: Some(integrity.summary),
        quality,
        phase_timings,
        artifact_bytes: output_stats.bytes,
        artifact_sha256: output_stats.sha256,
        row_counts: output_stats.rows,
        derived_indexes: derived_indexes(outputs),
    };
    write_json_pretty(&outputs.manifest, &manifest)?;
    Err(ProgramGraphError::Gate { diagnostics })
}

fn write_failed_graph(
    request: &ProgramGraphRequest,
    outputs: &ProgramGraphOutputPaths,
    input_manifest_sha256: &str,
    input_verified_tu_plan_sha256: Option<String>,
    input_flow_manifest_sha256: Option<String>,
    mut phase_timings: Vec<ProgramGraphPhaseTiming>,
    diagnostics: Vec<ProgramGraphDiagnostic>,
) -> Result<ProgramGraphOutput, ProgramGraphError> {
    remove_if_exists(&outputs.integrity)?;
    let phase_started = Instant::now();
    write_jsonl(
        &outputs.diagnostics,
        &diagnostics
            .iter()
            .map(|diagnostic| serde_json::to_value(diagnostic))
            .collect::<Result<Vec<_>, _>>()
            .map_err(ProgramGraphError::JsonValue)?,
    )?;
    phase_timings.push(ProgramGraphPhaseTiming::from_elapsed(
        "write_diagnostics",
        phase_started,
    ));
    let output_stats = output_file_stats(outputs)?;
    let missing_flow_endpoint_occurrence_count = diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.kind == "missing_flow_endpoint_occurrence")
        .count();
    let missing_call_argument_occurrence_count = diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.kind == "missing_call_argument_occurrence")
        .count();
    let quality = ProgramGraphQuality {
        diagnostic_count: diagnostics.len(),
        missing_flow_endpoint_occurrence_count,
        missing_call_argument_occurrence_count,
        ..ProgramGraphQuality::default()
    };
    let manifest = ProgramGraphManifest {
        schema_version: PROGRAM_GRAPH_SCHEMA_VERSION,
        graph_type: "compiler_verified_program_graph".to_string(),
        status: ProgramGraphStatus::Failed,
        failure_reason: diagnostics
            .first()
            .map(|diagnostic| diagnostic.message.clone()),
        input_verified_pipeline_manifest: request.verified_pipeline_manifest.clone(),
        input_verified_pipeline_manifest_sha256: input_manifest_sha256.to_string(),
        input_verified_tu_plan_sha256,
        input_flow_manifest_sha256,
        outputs: outputs.clone(),
        tu_count: 0,
        function_count: 0,
        cfg_block_count: 0,
        cfg_edge_count: 0,
        cfg_element_count: 0,
        occurrence_count: 0,
        occurrence_compact_cache_status: None,
        occurrence_compact_manifest: None,
        occurrence_compact_artifacts: BTreeMap::new(),
        callsite_count: 0,
        unknown_call_target_count: 0,
        unknown_call_target_by_reason: BTreeMap::new(),
        missing_flow_endpoint_occurrence_count,
        missing_call_argument_occurrence_count,
        symbol_count: 0,
        flow_edge_count: 0,
        node_count: 0,
        edge_count: 0,
        integrity_report: None,
        integrity_status: None,
        blocking_defect_count: 0,
        unanchored_component_count: 0,
        boundary_candidate_count: 0,
        callee_boundary_candidate_by_reason: BTreeMap::new(),
        integrity: None,
        quality,
        phase_timings,
        artifact_bytes: output_stats.bytes,
        artifact_sha256: output_stats.sha256,
        row_counts: output_stats.rows,
        derived_indexes: derived_indexes(outputs),
    };
    write_json_pretty(&outputs.manifest, &manifest)?;
    Err(ProgramGraphError::Gate { diagnostics })
}

fn artifact_hash(manifest: &VerifiedPipelineManifest, key: &str) -> Option<String> {
    manifest
        .artifacts
        .get(key)
        .map(|artifact| artifact.sha256.clone())
}

fn derived_indexes(
    outputs: &ProgramGraphOutputPaths,
) -> BTreeMap<String, ProgramGraphDerivedIndex> {
    [
        (
            "source_files",
            outputs.occurrence_compact.source_files.clone(),
            vec!["flow/symbol_occurrences.jsonl"],
        ),
        (
            "occurrence_trace_rows",
            outputs.occurrence_compact.trace_rows.clone(),
            vec!["flow/symbol_occurrences.jsonl"],
        ),
        (
            "occurrence_keyset_sha256",
            outputs.occurrence_compact.keyset_sha256.clone(),
            vec!["flow/symbol_occurrences.jsonl"],
        ),
        (
            "occurrence_id_table",
            outputs.occurrence_compact.id_table.clone(),
            vec!["flow/symbol_occurrences.jsonl"],
        ),
        (
            "callsite_index",
            outputs.callsite_index.clone(),
            vec!["flow/call_facts.jsonl"],
        ),
    ]
    .into_iter()
    .map(|(key, path, derived_from)| {
        (
            key.to_string(),
            ProgramGraphDerivedIndex {
                path,
                derived_from: derived_from.into_iter().map(str::to_string).collect(),
            },
        )
    })
    .collect()
}

fn legacy_occurrence_index_path(outputs: &ProgramGraphOutputPaths) -> PathBuf {
    outputs
        .manifest
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("occurrence_index.jsonl")
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProgramGraphOutput {
    pub manifest: ProgramGraphManifest,
    pub outputs: ProgramGraphOutputPaths,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProgramGraphOutputPaths {
    pub manifest: PathBuf,
    pub nodes: PathBuf,
    pub edges: PathBuf,
    pub tu_index: PathBuf,
    pub function_index: PathBuf,
    pub cfg_index: PathBuf,
    pub symbol_index: PathBuf,
    pub occurrence_compact: OccurrenceCompactOutputPaths,
    pub callsite_index: PathBuf,
    pub integrity: PathBuf,
    pub diagnostics: PathBuf,
}

impl ProgramGraphOutputPaths {
    pub fn under(out_dir: &Path) -> Self {
        Self {
            manifest: out_dir.join("program_graph_manifest.json"),
            nodes: out_dir.join("nodes.jsonl"),
            edges: out_dir.join("edges.jsonl"),
            tu_index: out_dir.join("tu_index.jsonl"),
            function_index: out_dir.join("function_index.jsonl"),
            cfg_index: out_dir.join("cfg_index.jsonl"),
            symbol_index: out_dir.join("symbol_index.jsonl"),
            occurrence_compact: OccurrenceCompactOutputPaths::under(
                &out_dir.join("occurrence_compact"),
            ),
            callsite_index: out_dir.join("callsite_index.jsonl"),
            integrity: out_dir.join("program_graph_integrity.json"),
            diagnostics: out_dir.join("diagnostics.jsonl"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OccurrenceCompactOutputPaths {
    pub manifest: PathBuf,
    pub keyset_sha256: PathBuf,
    pub id_table: PathBuf,
    pub trace_rows: PathBuf,
    pub source_files: PathBuf,
}

impl OccurrenceCompactOutputPaths {
    pub fn under(out_dir: &Path) -> Self {
        Self {
            manifest: out_dir.join("occurrence_compact_manifest.json"),
            keyset_sha256: out_dir.join("occurrence_keyset.sha256.bin"),
            id_table: out_dir.join("occurrence_id_table.bin"),
            trace_rows: out_dir.join("occurrence_trace_rows.jsonl"),
            source_files: out_dir.join("source_files.jsonl"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProgramGraphManifest {
    pub schema_version: u32,
    pub graph_type: String,
    pub status: ProgramGraphStatus,
    pub failure_reason: Option<String>,
    pub input_verified_pipeline_manifest: PathBuf,
    pub input_verified_pipeline_manifest_sha256: String,
    pub input_verified_tu_plan_sha256: Option<String>,
    pub input_flow_manifest_sha256: Option<String>,
    pub outputs: ProgramGraphOutputPaths,
    pub tu_count: usize,
    pub function_count: usize,
    pub cfg_block_count: usize,
    pub cfg_edge_count: usize,
    pub cfg_element_count: usize,
    pub occurrence_count: usize,
    pub occurrence_compact_cache_status: Option<OccurrenceCompactCacheStatus>,
    pub occurrence_compact_manifest: Option<PathBuf>,
    pub occurrence_compact_artifacts: BTreeMap<String, ProgramGraphArtifactInfo>,
    pub callsite_count: usize,
    pub unknown_call_target_count: usize,
    pub unknown_call_target_by_reason: BTreeMap<String, usize>,
    pub missing_flow_endpoint_occurrence_count: usize,
    pub missing_call_argument_occurrence_count: usize,
    pub symbol_count: usize,
    pub flow_edge_count: usize,
    pub node_count: usize,
    pub edge_count: usize,
    #[serde(default)]
    pub integrity_report: Option<PathBuf>,
    #[serde(default)]
    pub integrity_status: Option<ProgramGraphIntegrityStatus>,
    #[serde(default)]
    pub blocking_defect_count: usize,
    #[serde(default)]
    pub unanchored_component_count: usize,
    #[serde(default)]
    pub boundary_candidate_count: usize,
    #[serde(default)]
    pub callee_boundary_candidate_by_reason: BTreeMap<String, usize>,
    #[serde(default)]
    pub integrity: Option<ProgramGraphIntegritySummary>,
    pub quality: ProgramGraphQuality,
    pub phase_timings: Vec<ProgramGraphPhaseTiming>,
    pub artifact_bytes: BTreeMap<String, u64>,
    pub artifact_sha256: BTreeMap<String, String>,
    pub row_counts: BTreeMap<String, usize>,
    pub derived_indexes: BTreeMap<String, ProgramGraphDerivedIndex>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum OccurrenceCompactCacheStatus {
    Generated,
    Reused,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProgramGraphArtifactInfo {
    pub path: PathBuf,
    pub sha256: String,
    pub bytes: u64,
    pub row_count: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProgramGraphDerivedIndex {
    pub path: PathBuf,
    pub derived_from: Vec<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProgramGraphIntegrityStatus {
    Passed,
    Warning,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProgramGraphIntegrityOutput {
    pub status: ProgramGraphIntegrityStatus,
    pub summary: ProgramGraphIntegritySummary,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProgramGraphIntegritySummary {
    pub node_count: usize,
    pub edge_count: usize,
    pub orphan_occurrence: usize,
    pub orphan_cfg_element: usize,
    pub orphan_cfg_block: usize,
    pub orphan_function: usize,
    pub callsite_without_callee: usize,
    pub callee_without_function: usize,
    pub flow_edge_without_cfg: usize,
    pub flow_edge_without_function: usize,
    pub disconnected_component_count: usize,
    pub unanchored_component_count: usize,
    pub graph_edge_missing_endpoint_count: usize,
    pub boundary_candidate_count: usize,
    pub callee_boundary_candidate_by_reason: BTreeMap<String, usize>,
    pub blocking_defect_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProgramGraphPhaseTiming {
    pub phase: String,
    pub duration_ms: u64,
}

impl ProgramGraphPhaseTiming {
    fn from_elapsed(phase: impl Into<String>, started: Instant) -> Self {
        Self {
            phase: phase.into(),
            duration_ms: started.elapsed().as_millis() as u64,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProgramGraphStatus {
    Succeeded,
    Failed,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProgramGraphQuality {
    pub diagnostic_count: usize,
    pub orphan_tu_count: usize,
    pub orphan_cfg_binding_count: usize,
    pub unknown_function_ref_count: usize,
    pub unknown_block_ref_count: usize,
    pub unknown_element_ref_count: usize,
    pub missing_source_span_count: usize,
    pub missing_flow_endpoint_occurrence_count: usize,
    pub missing_call_argument_occurrence_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProgramGraphDiagnostic {
    pub severity: String,
    pub kind: String,
    pub message: String,
}

impl ProgramGraphDiagnostic {
    fn error(kind: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            severity: "error".to_string(),
            kind: kind.into(),
            message: message.into(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct GraphCounts {
    node_count: usize,
    edge_count: usize,
}

#[derive(Debug)]
pub enum ProgramGraphError {
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    Json {
        path: PathBuf,
        source: serde_json::Error,
    },
    JsonValue(serde_json::Error),
    MissingArtifact(String),
    Gate {
        diagnostics: Vec<ProgramGraphDiagnostic>,
    },
}

impl ProgramGraphError {
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::MissingArtifact(_) => 31,
            Self::Gate { .. } => 32,
            Self::Io { .. } | Self::Json { .. } | Self::JsonValue(_) => 30,
        }
    }
}

impl fmt::Display for ProgramGraphError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, source } => {
                write!(
                    f,
                    "program graph I/O error at {}: {}",
                    path.display(),
                    source
                )
            }
            Self::Json { path, source } => {
                write!(
                    f,
                    "program graph JSON error at {}: {}",
                    path.display(),
                    source
                )
            }
            Self::JsonValue(source) => write!(f, "program graph JSON error: {source}"),
            Self::MissingArtifact(key) => {
                write!(f, "program graph missing artifact `{key}`")
            }
            Self::Gate { diagnostics } => write!(
                f,
                "program graph input gate rejected verified artifact package with {} diagnostics",
                diagnostics.len()
            ),
        }
    }
}

impl Error for ProgramGraphError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Json { source, .. } => Some(source),
            Self::JsonValue(source) => Some(source),
            Self::MissingArtifact(_) | Self::Gate { .. } => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reverse_compile::ReverseCompileRunner;
    use crate::verified_flow::{
        FlowQualitySummary, VerifiedArtifact, VerifiedFlowOutputPaths, VerifiedPipelineStatus,
        VerifiedTranslationUnit, VerifyAssurance, VerifyManifestSection,
        VERIFIED_FLOW_SCHEMA_VERSION,
    };
    use occurrence_compact::{occurrence_digest, read_keyset};
    use serde_json::json;
    use sha2::{Digest, Sha256};
    use std::io::Write;
    use std::rc::Rc;
    use std::time::{SystemTime, UNIX_EPOCH};
    use validation::StringInternPool;

    #[test]
    fn build_program_graph_writes_graph_from_sealed_artifacts() {
        let package = sealed_fixture("program-graph-ok", FixtureEdit::None);
        let out_dir = package.root.join("graph");
        fs::create_dir_all(&out_dir).unwrap();
        fs::write(out_dir.join("occurrence_index.jsonl"), "stale full index").unwrap();

        let output = build_program_graph(&ProgramGraphRequest {
            verified_pipeline_manifest: package.manifest_path.clone(),
            out_dir,
        })
        .unwrap();

        assert_eq!(output.manifest.status, ProgramGraphStatus::Succeeded);
        assert_eq!(output.manifest.quality.diagnostic_count, 0);
        assert_eq!(output.manifest.quality.orphan_tu_count, 0);
        assert_eq!(output.manifest.quality.orphan_cfg_binding_count, 0);
        assert_eq!(output.manifest.quality.unknown_function_ref_count, 0);
        assert_eq!(output.manifest.quality.unknown_block_ref_count, 0);
        assert!(output.manifest.node_count > 0);
        assert!(output.manifest.edge_count > 0);
        assert!(output.outputs.nodes.is_file());
        assert!(output.outputs.edges.is_file());
        let graph_edges = fs::read_to_string(&output.outputs.edges).unwrap();
        let summary_edge = graph_edges
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .find(|edge| edge["summary_id"] == "summary:0")
            .expect("missing summary provenance on Program Graph edge");
        assert_eq!(summary_edge["call_id"], "call:0");
        assert_eq!(summary_edge["confidence"], "interprocedural_summary");
        assert!(output.outputs.tu_index.is_file());
        assert!(output.outputs.function_index.is_file());
        assert!(output.outputs.cfg_index.is_file());
        assert!(output.outputs.symbol_index.is_file());
        assert!(output.outputs.occurrence_compact.manifest.is_file());
        assert!(output.outputs.occurrence_compact.keyset_sha256.is_file());
        assert!(output.outputs.occurrence_compact.id_table.is_file());
        assert!(output.outputs.occurrence_compact.trace_rows.is_file());
        assert!(output.outputs.occurrence_compact.source_files.is_file());
        assert!(output.outputs.callsite_index.is_file());
        assert!(output.outputs.integrity.is_file());
        assert!(!output
            .outputs
            .manifest
            .parent()
            .unwrap()
            .join("occurrence_index.jsonl")
            .exists());
        assert!(!output
            .outputs
            .manifest
            .parent()
            .unwrap()
            .join("occurrence_keyset.jsonl")
            .exists());
        assert!(!output
            .outputs
            .manifest
            .parent()
            .unwrap()
            .join("occurrence_trace_index.jsonl")
            .exists());
        assert_eq!(output.manifest.occurrence_count, 2);
        assert_eq!(
            output.manifest.occurrence_compact_cache_status,
            Some(OccurrenceCompactCacheStatus::Generated)
        );
        assert_eq!(
            output.manifest.occurrence_compact_manifest,
            Some(output.outputs.occurrence_compact.manifest.clone())
        );
        assert_eq!(
            output
                .manifest
                .occurrence_compact_artifacts
                .get("occurrence_keyset_sha256")
                .unwrap()
                .row_count,
            Some(2)
        );
        assert_eq!(
            output
                .manifest
                .occurrence_compact_artifacts
                .get("occurrence_trace_rows")
                .unwrap()
                .row_count,
            Some(2)
        );
        assert_eq!(output.manifest.callsite_count, 1);
        assert_eq!(output.manifest.unknown_call_target_count, 0);
        assert!(output.manifest.unknown_call_target_by_reason.is_empty());
        assert_eq!(
            output.manifest.integrity_status,
            Some(ProgramGraphIntegrityStatus::Passed)
        );
        let integrity = output.manifest.integrity.as_ref().unwrap();
        assert_eq!(integrity.node_count, output.manifest.node_count);
        assert_eq!(integrity.edge_count, output.manifest.edge_count);
        assert_eq!(integrity.orphan_occurrence, 0);
        assert_eq!(integrity.orphan_cfg_element, 0);
        assert_eq!(integrity.orphan_cfg_block, 0);
        assert_eq!(integrity.orphan_function, 0);
        assert_eq!(integrity.callsite_without_callee, 0);
        assert_eq!(integrity.callee_without_function, 0);
        assert_eq!(integrity.flow_edge_without_cfg, 0);
        assert_eq!(integrity.flow_edge_without_function, 0);
        assert!(integrity.disconnected_component_count > 0);
        assert_eq!(
            output.manifest.integrity_report,
            Some(output.outputs.integrity.clone())
        );
        assert_eq!(output.manifest.missing_flow_endpoint_occurrence_count, 0);
        assert_eq!(output.manifest.missing_call_argument_occurrence_count, 0);
        assert_eq!(
            output.manifest.row_counts.get("nodes"),
            Some(&output.manifest.node_count)
        );
        assert_eq!(
            output.manifest.row_counts.get("edges"),
            Some(&output.manifest.edge_count)
        );
        assert_eq!(output.manifest.row_counts.get("diagnostics"), Some(&0));
        assert_eq!(
            output.manifest.row_counts.get("occurrence_trace_rows"),
            Some(&2)
        );
        assert!(!output
            .manifest
            .row_counts
            .contains_key("occurrence_keyset_sha256"));
        assert!(!output
            .manifest
            .row_counts
            .contains_key("occurrence_id_table"));
        assert_eq!(output.manifest.row_counts.get("source_files"), Some(&1));
        assert_eq!(output.manifest.row_counts.get("callsite_index"), Some(&1));
        assert!(!output
            .manifest
            .row_counts
            .contains_key("program_graph_integrity"));
        assert_eq!(
            output.manifest.artifact_bytes.get("nodes"),
            Some(&fs::metadata(&output.outputs.nodes).unwrap().len())
        );
        assert_eq!(
            output.manifest.artifact_bytes.get("occurrence_trace_rows"),
            Some(
                &fs::metadata(&output.outputs.occurrence_compact.trace_rows)
                    .unwrap()
                    .len()
            )
        );
        assert_eq!(
            output.manifest.artifact_bytes.get("source_files"),
            Some(
                &fs::metadata(&output.outputs.occurrence_compact.source_files)
                    .unwrap()
                    .len()
            )
        );
        assert_eq!(
            output
                .manifest
                .artifact_sha256
                .get("occurrence_keyset_sha256"),
            Some(&sha256(&output.outputs.occurrence_compact.keyset_sha256))
        );
        assert_eq!(
            output
                .manifest
                .artifact_sha256
                .get("program_graph_integrity"),
            Some(&sha256(&output.outputs.integrity))
        );
        assert_eq!(
            output
                .manifest
                .derived_indexes
                .get("occurrence_trace_rows")
                .unwrap()
                .derived_from,
            vec!["flow/symbol_occurrences.jsonl".to_string()]
        );
        assert_eq!(
            output
                .manifest
                .derived_indexes
                .get("occurrence_keyset_sha256")
                .unwrap()
                .derived_from,
            vec!["flow/symbol_occurrences.jsonl".to_string()]
        );
        assert_eq!(
            output
                .manifest
                .derived_indexes
                .get("callsite_index")
                .unwrap()
                .derived_from,
            vec!["flow/call_facts.jsonl".to_string()]
        );
        for phase in [
            "read_verified_pipeline_manifest",
            "validate_verified_artifacts",
            "read_verified_tu_plan",
            "load_retained_facts",
            "validate_program_graph_inputs",
            "write_graph_artifacts",
            "write_program_graph_integrity",
            "write_diagnostics",
        ] {
            assert!(output
                .manifest
                .phase_timings
                .iter()
                .any(|timing| timing.phase == phase));
        }
        let nodes = fs::read_to_string(&output.outputs.nodes).unwrap();
        let edges = fs::read_to_string(&output.outputs.edges).unwrap();
        let symbol_index = fs::read_to_string(&output.outputs.symbol_index).unwrap();
        let source_files =
            fs::read_to_string(&output.outputs.occurrence_compact.source_files).unwrap();
        let occurrence_trace_rows =
            fs::read_to_string(&output.outputs.occurrence_compact.trace_rows).unwrap();
        let occurrence_keyset =
            read_keyset(&output.outputs.occurrence_compact.keyset_sha256).unwrap();
        let callsite_index = fs::read_to_string(&output.outputs.callsite_index).unwrap();
        let integrity_report = fs::read_to_string(&output.outputs.integrity).unwrap();
        assert!(nodes.contains("\"kind\":\"flow_symbol_ref\""));
        assert!(edges.contains("\"kind\":\"flow\""));
        assert!(symbol_index.contains("\"occurrence_id\":\"occ:a\""));
        assert!(source_files.contains("\"file_id\""));
        assert!(source_files.contains("\"path\""));
        assert!(occurrence_trace_rows.contains("\"ordinal\":"));
        assert!(occurrence_trace_rows.contains("\"function_id\":\"fn:0\""));
        assert!(occurrence_trace_rows.contains("\"access_path\":\"obj.inner.value\""));
        assert!(occurrence_trace_rows.contains("\"cfg_block_id\":\"fn:0:cfg:0\""));
        assert!(occurrence_trace_rows.contains("\"file_id\""));
        assert!(occurrence_trace_rows.contains("\"line\":1"));
        assert!(!occurrence_trace_rows.contains("\"occurrence_id\""));
        assert!(!occurrence_trace_rows.contains("\"target_name\""));
        assert!(!occurrence_trace_rows.contains("\"target_usr\""));
        assert!(!occurrence_trace_rows.contains("\"collector\""));
        assert!(!occurrence_trace_rows.contains("\"path\""));
        assert!(occurrence_keyset.contains_occurrence_id("occ:a"));
        assert!(occurrence_keyset.contains_occurrence_id("occ:b"));
        assert!(!occurrence_keyset.contains_occurrence_id("missing"));
        assert!(callsite_index.contains("\"callsite_id\":\"call:0\""));
        assert!(callsite_index.contains("\"callee_resolution\":\"direct\""));
        assert!(callsite_index.contains("\"callee_resolution_reason\":\"direct\""));
        assert!(integrity_report.contains("\"report_type\": \"program_graph_integrity\""));
        assert!(integrity_report.contains("\"orphan_occurrence\": 0"));
        assert!(
            callsite_index.find("\"occ:a\"").unwrap() < callsite_index.find("\"occ:b\"").unwrap()
        );
    }

    #[test]
    fn string_intern_pool_reuses_equal_strings() {
        let mut pool = StringInternPool::default();
        let first = pool.intern("same-id");
        let second = pool.intern("same-id");
        let third = pool.intern("different-id");

        assert!(Rc::ptr_eq(&first, &second));
        assert!(!Rc::ptr_eq(&first, &third));
    }

    #[test]
    fn program_graph_reuses_occurrence_compact_cache_on_warm_build() {
        let package = sealed_fixture("program-graph-warm-cache", FixtureEdit::None);
        let out_dir = package.root.join("graph");

        let cold = build_program_graph(&ProgramGraphRequest {
            verified_pipeline_manifest: package.manifest_path.clone(),
            out_dir: out_dir.clone(),
        })
        .unwrap();
        let cold_keyset_sha = sha256(&cold.outputs.occurrence_compact.keyset_sha256);

        let warm = build_program_graph(&ProgramGraphRequest {
            verified_pipeline_manifest: package.manifest_path,
            out_dir,
        })
        .unwrap();

        assert_eq!(
            cold.manifest.occurrence_compact_cache_status,
            Some(OccurrenceCompactCacheStatus::Generated)
        );
        assert_eq!(
            warm.manifest.occurrence_compact_cache_status,
            Some(OccurrenceCompactCacheStatus::Reused)
        );
        assert_eq!(
            sha256(&warm.outputs.occurrence_compact.keyset_sha256),
            cold_keyset_sha
        );
    }

    #[test]
    fn program_graph_rebuilds_compact_cache_when_symbol_occurrences_hash_changes() {
        let package = sealed_fixture("program-graph-symbol-rebuild", FixtureEdit::None);
        let out_dir = package.root.join("graph");

        build_program_graph(&ProgramGraphRequest {
            verified_pipeline_manifest: package.manifest_path.clone(),
            out_dir: out_dir.clone(),
        })
        .unwrap();

        let symbol_occurrences = package.root.join("flow/symbol_occurrences.jsonl");
        let extra = json!({
            "occurrence_id": "occ:c",
            "tu_id": 0,
            "role": "read",
            "target_name": "c",
            "enclosing_function_id": "fn:0",
            "path": package.root.join("main.cc"),
            "range": test_range(),
            "cfg_block_id": "fn:0:cfg:0",
            "cfg_element_id": "el:0",
        });
        let mut file = fs::OpenOptions::new()
            .append(true)
            .open(&symbol_occurrences)
            .unwrap();
        writeln!(file, "{}", serde_json::to_string(&extra).unwrap()).unwrap();
        refresh_manifest_artifact(
            &package.manifest_path,
            "symbol_occurrences",
            &symbol_occurrences,
        );

        let output = build_program_graph(&ProgramGraphRequest {
            verified_pipeline_manifest: package.manifest_path,
            out_dir,
        })
        .unwrap();

        assert_eq!(
            output.manifest.occurrence_compact_cache_status,
            Some(OccurrenceCompactCacheStatus::Generated)
        );
        assert_eq!(output.manifest.occurrence_count, 3);
        assert!(
            read_keyset(&output.outputs.occurrence_compact.keyset_sha256)
                .unwrap()
                .contains_occurrence_id("occ:c")
        );
    }

    #[test]
    fn program_graph_rebuilds_compact_cache_when_cfg_element_hash_changes() {
        let package = sealed_fixture("program-graph-cfg-rebuild", FixtureEdit::None);
        let out_dir = package.root.join("graph");

        build_program_graph(&ProgramGraphRequest {
            verified_pipeline_manifest: package.manifest_path.clone(),
            out_dir: out_dir.clone(),
        })
        .unwrap();

        let cfg_elements = package.root.join("flow/cfg_elements.jsonl");
        fs::OpenOptions::new()
            .append(true)
            .open(&cfg_elements)
            .unwrap()
            .write_all(b" \n")
            .unwrap();
        refresh_manifest_artifact(&package.manifest_path, "cfg_elements", &cfg_elements);

        let output = build_program_graph(&ProgramGraphRequest {
            verified_pipeline_manifest: package.manifest_path,
            out_dir,
        })
        .unwrap();

        assert_eq!(
            output.manifest.occurrence_compact_cache_status,
            Some(OccurrenceCompactCacheStatus::Generated)
        );
        assert_eq!(output.manifest.occurrence_count, 2);
    }

    #[test]
    fn sha256_keyset_contains_existing_occurrence() {
        let package = sealed_fixture("program-graph-keyset-contains", FixtureEdit::None);
        let output = build_program_graph(&ProgramGraphRequest {
            verified_pipeline_manifest: package.manifest_path,
            out_dir: package.root.join("graph"),
        })
        .unwrap();
        let keyset = read_keyset(&output.outputs.occurrence_compact.keyset_sha256).unwrap();

        assert!(keyset.contains_occurrence_id("occ:a"));
        assert!(keyset.contains_occurrence_id("occ:b"));
        assert!(!keyset.contains_occurrence_id("occ:missing"));
    }

    #[test]
    fn sha256_keyset_rejects_bad_magic_or_bad_count() {
        let root = tempfile_dir("program-graph-bad-keyset");
        let bad_magic = root.join("bad-magic.bin");
        fs::write(&bad_magic, b"not-a-keyset").unwrap();
        assert!(read_keyset(&bad_magic).is_err());

        let bad_count = root.join("bad-count.bin");
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"PGOKST1\0");
        bytes.extend_from_slice(&2_u64.to_le_bytes());
        bytes.extend_from_slice(&occurrence_digest("occ:a"));
        fs::write(&bad_count, bytes).unwrap();
        assert!(read_keyset(&bad_count).is_err());
    }

    #[test]
    fn flow_and_call_validation_use_compact_keyset() {
        let package = sealed_fixture("program-graph-corrupt-keyset", FixtureEdit::None);
        let out_dir = package.root.join("graph");

        build_program_graph(&ProgramGraphRequest {
            verified_pipeline_manifest: package.manifest_path.clone(),
            out_dir: out_dir.clone(),
        })
        .unwrap();

        let outputs = ProgramGraphOutputPaths::under(&out_dir);
        write_single_digest_keyset(&outputs.occurrence_compact.keyset_sha256, "occ:a");
        rewrite_compact_manifest_artifact_hash(
            &outputs.occurrence_compact.manifest,
            "occurrence_keyset_sha256",
            &outputs.occurrence_compact.keyset_sha256,
            Some(1),
            Some(1),
        );

        let error = build_program_graph(&ProgramGraphRequest {
            verified_pipeline_manifest: package.manifest_path,
            out_dir,
        })
        .unwrap_err();

        let ProgramGraphError::Gate { diagnostics } = error else {
            panic!("expected gate error");
        };
        assert!(diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind == "missing_flow_endpoint_occurrence"));
        assert!(diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind == "missing_call_argument_occurrence"));
    }

    #[test]
    fn build_program_graph_rejects_hash_mismatch() {
        let package = sealed_fixture("program-graph-hash", FixtureEdit::TamperFlowEdges);

        let error = build_program_graph(&ProgramGraphRequest {
            verified_pipeline_manifest: package.manifest_path,
            out_dir: package.root.join("graph"),
        })
        .unwrap_err();

        assert!(matches!(error, ProgramGraphError::Gate { .. }));
    }

    #[test]
    fn build_program_graph_rejects_unknown_cfg_refs() {
        let package = sealed_fixture("program-graph-cfg-ref", FixtureEdit::UnknownCfgBlock);

        let error = build_program_graph(&ProgramGraphRequest {
            verified_pipeline_manifest: package.manifest_path,
            out_dir: package.root.join("graph"),
        })
        .unwrap_err();

        let ProgramGraphError::Gate { diagnostics } = error else {
            panic!("expected gate error");
        };
        assert!(diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind == "unknown_block_ref"));
    }

    #[test]
    fn build_program_graph_rejects_non_succeeded_pipeline() {
        let package = sealed_fixture("program-graph-status", FixtureEdit::FailedPipeline);

        let error = build_program_graph(&ProgramGraphRequest {
            verified_pipeline_manifest: package.manifest_path,
            out_dir: package.root.join("graph"),
        })
        .unwrap_err();

        let ProgramGraphError::Gate { diagnostics } = error else {
            panic!("expected gate error");
        };
        assert!(diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind == "pipeline_not_succeeded"));
    }

    #[test]
    fn build_program_graph_rejects_flow_edge_with_missing_from_occurrence() {
        let package = sealed_fixture("program-graph-missing-from", FixtureEdit::MissingFlowFrom);

        let error = build_program_graph(&ProgramGraphRequest {
            verified_pipeline_manifest: package.manifest_path,
            out_dir: package.root.join("graph"),
        })
        .unwrap_err();

        let ProgramGraphError::Gate { diagnostics } = error else {
            panic!("expected gate error");
        };
        assert!(diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind == "missing_flow_endpoint_occurrence"));
    }

    #[test]
    fn build_program_graph_rejects_flow_edge_with_missing_to_occurrence() {
        let package = sealed_fixture("program-graph-missing-to", FixtureEdit::MissingFlowTo);

        let error = build_program_graph(&ProgramGraphRequest {
            verified_pipeline_manifest: package.manifest_path,
            out_dir: package.root.join("graph"),
        })
        .unwrap_err();

        let ProgramGraphError::Gate { diagnostics } = error else {
            panic!("expected gate error");
        };
        assert!(diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind == "missing_flow_endpoint_occurrence"));
    }

    #[test]
    fn build_program_graph_rejects_call_fact_with_missing_argument_occurrence() {
        let package = sealed_fixture(
            "program-graph-missing-call-arg",
            FixtureEdit::MissingCallArg,
        );

        let error = build_program_graph(&ProgramGraphRequest {
            verified_pipeline_manifest: package.manifest_path,
            out_dir: package.root.join("graph"),
        })
        .unwrap_err();

        let ProgramGraphError::Gate { diagnostics } = error else {
            panic!("expected gate error");
        };
        assert!(diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind == "missing_call_argument_occurrence"));
    }

    #[test]
    fn build_program_graph_counts_unknown_call_targets_without_failing() {
        let package = sealed_fixture("program-graph-unknown-call", FixtureEdit::UnknownCallTarget);

        let output = build_program_graph(&ProgramGraphRequest {
            verified_pipeline_manifest: package.manifest_path,
            out_dir: package.root.join("graph"),
        })
        .unwrap();

        assert_eq!(output.manifest.status, ProgramGraphStatus::Succeeded);
        assert_eq!(output.manifest.unknown_call_target_count, 1);
        assert_eq!(
            output
                .manifest
                .unknown_call_target_by_reason
                .get("external_or_unindexed"),
            Some(&1)
        );
        assert_eq!(
            output.manifest.integrity_status,
            Some(ProgramGraphIntegrityStatus::Passed)
        );
        assert_eq!(
            output
                .manifest
                .integrity
                .as_ref()
                .unwrap()
                .callee_without_function,
            1
        );
        assert_eq!(output.manifest.blocking_defect_count, 0);
        assert_eq!(output.manifest.boundary_candidate_count, 1);
        assert_eq!(
            output
                .manifest
                .callee_boundary_candidate_by_reason
                .get("external_or_unindexed"),
            Some(&1)
        );
        let callsite_index = fs::read_to_string(&output.outputs.callsite_index).unwrap();
        assert!(callsite_index.contains("\"callee_resolution\":\"unknown\""));
        assert!(callsite_index.contains("\"callee_resolution_reason\":\"external_or_unindexed\""));
    }

    #[test]
    fn program_graph_integrity_counts_callsite_without_callee() {
        let package = sealed_fixture(
            "program-graph-missing-callee",
            FixtureEdit::MissingCalleeUsr,
        );

        let output = build_program_graph(&ProgramGraphRequest {
            verified_pipeline_manifest: package.manifest_path,
            out_dir: package.root.join("graph"),
        })
        .unwrap();

        assert_eq!(output.manifest.status, ProgramGraphStatus::Succeeded);
        assert_eq!(
            output.manifest.integrity_status,
            Some(ProgramGraphIntegrityStatus::Passed)
        );
        assert_eq!(
            output
                .manifest
                .integrity
                .as_ref()
                .unwrap()
                .callsite_without_callee,
            1
        );
        assert_eq!(output.manifest.blocking_defect_count, 0);
        assert_eq!(output.manifest.boundary_candidate_count, 1);
        assert_eq!(
            output
                .manifest
                .callee_boundary_candidate_by_reason
                .get("missing_callee_usr"),
            Some(&1)
        );
        assert_eq!(
            output
                .manifest
                .unknown_call_target_by_reason
                .get("missing_callee_usr"),
            Some(&1)
        );
    }

    struct SealedFixture {
        root: PathBuf,
        manifest_path: PathBuf,
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum FixtureEdit {
        None,
        TamperFlowEdges,
        UnknownCfgBlock,
        FailedPipeline,
        MissingFlowFrom,
        MissingFlowTo,
        MissingCallArg,
        UnknownCallTarget,
        MissingCalleeUsr,
    }

    fn sealed_fixture(name: &str, edit: FixtureEdit) -> SealedFixture {
        let root = tempfile_dir(name);
        let verify_dir = root.join("verify");
        let flow_dir = root.join("flow");
        fs::create_dir_all(&verify_dir).unwrap();
        fs::create_dir_all(&flow_dir).unwrap();
        let outputs = VerifiedFlowOutputPaths::under(&root);

        let range = json!({
            "start": {"line": 1, "column": 1, "offset": 0},
            "end": {"line": 1, "column": 4, "offset": 3}
        });
        write_json_pretty_test(
            &outputs.verified_tu_plan,
            &crate::verified_flow::VerifiedTuPlan {
                schema_version: VERIFIED_FLOW_SCHEMA_VERSION,
                project_root: root.clone(),
                raw_compile_db_path: root.join("raw_compile_commands.json"),
                runner: ReverseCompileRunner::Native,
                translation_units: vec![VerifiedTranslationUnit {
                    index: 0,
                    file: root.join("main.cc").to_string_lossy().to_string(),
                    working_dir: root.to_string_lossy().to_string(),
                    compiler: "clang++".to_string(),
                    compiler_kind: "clang".to_string(),
                    compiler_wrapper: None,
                    trusted_compiler: true,
                    frontend_args: vec!["main.cc".to_string()],
                    verification_args: vec!["main.cc".to_string(), "-fsyntax-only".to_string()],
                    flow_dump_args: vec!["main.cc".to_string()],
                    removed_flags: Vec::new(),
                    response_files: Vec::new(),
                    source_exists: Some(true),
                    working_dir_exists: Some(true),
                }],
            },
        );
        write_json_pretty_test(&outputs.verified_compile_commands, &json!([]));
        write_json_pretty_test(&outputs.verify_report, &json!({"status": "ok"}));
        write_json_pretty_test(&outputs.verify_markdown, &"ok");
        write_json_pretty_test(&outputs.flow_manifest, &json!({"schema_version": 1}));

        write_jsonl_test(
            &flow_dir.join("functions.jsonl"),
            &[json!({
                "function_id": "fn:0",
                "tu_id": 0,
                "usr": "usr:main",
                "path": root.join("main.cc"),
                "range": range,
                "qualified_name": "main",
                "display_name": "main",
            })],
        );
        write_jsonl_test(
            &flow_dir.join("cfg_blocks.jsonl"),
            &[
                json!({
                    "block_id": "fn:0:cfg:0",
                    "function_id": "fn:0",
                    "tu_id": 0,
                    "path": root.join("main.cc"),
                    "range": range,
                    "synthetic": false,
                }),
                json!({
                    "block_id": "fn:0:cfg:1",
                    "function_id": "fn:0",
                    "tu_id": 0,
                    "path": root.join("main.cc"),
                    "range": range,
                    "synthetic": false,
                }),
            ],
        );
        write_jsonl_test(
            &flow_dir.join("cfg_edges.jsonl"),
            &[json!({
                "edge_id": "cfg:e0",
                "function_id": "fn:0",
                "tu_id": 0,
                "from_block_id": "fn:0:cfg:0",
                "to_block_id": if edit == FixtureEdit::UnknownCfgBlock { "missing" } else { "fn:0:cfg:1" },
                "synthetic": false,
            })],
        );
        write_jsonl_test(
            &flow_dir.join("cfg_elements.jsonl"),
            &[json!({
                "element_id": "el:0",
                "function_id": "fn:0",
                "block_id": "fn:0:cfg:0",
                "tu_id": 0,
                "path": root.join("main.cc"),
                "range": range,
                "statement_kind": "DeclStmt",
            })],
        );
        write_jsonl_test(
            &flow_dir.join("symbol_occurrences.jsonl"),
            &[
                json!({
                    "occurrence_id": "occ:a",
                    "tu_id": 0,
                    "role": "read",
                    "target_name": "a",
                    "access_path": "obj.inner.value",
                    "enclosing_function_id": "fn:0",
                    "path": root.join("main.cc"),
                    "range": range,
                    "cfg_block_id": "fn:0:cfg:0",
                    "cfg_element_id": "el:0",
                }),
                json!({
                    "occurrence_id": "occ:b",
                    "tu_id": 0,
                    "role": "write",
                    "target_name": "b",
                    "enclosing_function_id": "fn:0",
                    "path": root.join("main.cc"),
                    "range": range,
                    "cfg_block_id": "fn:0:cfg:0",
                    "cfg_element_id": "el:0",
                }),
            ],
        );
        write_jsonl_test(&flow_dir.join("var_accesses.jsonl"), &[]);
        let callee_usr = match edit {
            FixtureEdit::UnknownCallTarget => Value::String("usr:missing".to_string()),
            FixtureEdit::MissingCalleeUsr => Value::Null,
            _ => Value::String("usr:main".to_string()),
        };
        write_jsonl_test(
            &flow_dir.join("call_facts.jsonl"),
            &[json!({
                "call_id": "call:0",
                "tu_id": 0,
                "callee_usr": callee_usr,
                "callee_name": "main",
                "enclosing_function_id": "fn:0",
                "argument_occurrence_ids": if edit == FixtureEdit::MissingCallArg { json!(["occ:a", "missing"]) } else { json!(["occ:a", "occ:b"]) },
                "path": root.join("main.cc"),
                "range": range,
                "confidence": "compiler_ast",
                "cfg_block_id": "fn:0:cfg:0",
                "cfg_element_id": "el:0",
            })],
        );
        write_jsonl_test(
            &flow_dir.join("flow_edges.jsonl"),
            &[json!({
                "edge_id": "flow:e0",
                "tu_id": 0,
                "kind": "assignment",
                "from_occurrence_id": if edit == FixtureEdit::MissingFlowFrom { "missing_from" } else { "occ:a" },
                "to_occurrence_id": if edit == FixtureEdit::MissingFlowTo { "missing_to" } else { "occ:b" },
                "evidence_path": root.join("main.cc"),
                "evidence_range": range,
                "confidence": "interprocedural_summary",
                "call_id": "call:0",
                "summary_id": "summary:0",
                "cfg_block_id": "fn:0:cfg:0",
                "cfg_element_id": "el:0",
            })],
        );
        write_jsonl_test(&flow_dir.join("diagnostics.jsonl"), &[]);

        let artifacts = artifact_map(&outputs);
        if edit == FixtureEdit::TamperFlowEdges {
            write_jsonl_test(
                &flow_dir.join("flow_edges.jsonl"),
                &[json!({"edge_id": "tampered"})],
            );
        }

        let manifest = VerifiedPipelineManifest {
            schema_version: VERIFIED_FLOW_SCHEMA_VERSION,
            pipeline: PIPELINE_NAME.to_string(),
            status: if edit == FixtureEdit::FailedPipeline {
                VerifiedPipelineStatus::Failed {
                    stage: "test".to_string(),
                }
            } else {
                VerifiedPipelineStatus::Succeeded
            },
            failure_reason: None,
            project_root: root.clone(),
            compdb: root.join("compile_commands.json"),
            runner: ReverseCompileRunner::Native,
            outputs: outputs.clone(),
            verify: Some(VerifyManifestSection {
                status: "passed".to_string(),
                report_path: outputs.verify_report.clone(),
                report_hash: Some(sha256(&outputs.verify_report)),
                markdown_path: outputs.verify_markdown.clone(),
                tu_count: 1,
                failed_count: 0,
                skipped_count: 0,
                diagnostics: 0,
                assurance: VerifyAssurance {
                    l0_compile_db_well_formed: true,
                    l1_command_sanitized: true,
                    l2_syntax_semantic_valid: true,
                },
            }),
            flow: Some(FlowQualitySummary {
                manifest_path: outputs.flow_manifest.clone(),
                functions_path: flow_dir.join("functions.jsonl"),
                cfg_blocks_path: flow_dir.join("cfg_blocks.jsonl"),
                cfg_edges_path: flow_dir.join("cfg_edges.jsonl"),
                cfg_elements_path: flow_dir.join("cfg_elements.jsonl"),
                flow_edges_path: flow_dir.join("flow_edges.jsonl"),
                abstract_locations_path: flow_dir.join("abstract_locations.jsonl"),
                function_summary_constraints_path: flow_dir
                    .join("function_summary_constraints.jsonl"),
                function_summaries_path: flow_dir.join("function_summaries.jsonl"),
                fact_owners_path: flow_dir.join("fact_owners.json"),
                call_bindings_path: flow_dir.join("call_bindings.jsonl"),
                diagnostics_path: flow_dir.join("diagnostics.jsonl"),
                translation_unit_count: 1,
                parsed_translation_unit_count: 1,
                failed_translation_unit_count: 0,
                function_count: 1,
                cfg_block_count: 2,
                cfg_edge_count: 1,
                cfg_element_count: 1,
                flow_edge_count: 1,
                def_use_edge_count: 0,
                def_use_jsonl_count: 0,
                abstract_location_count: 0,
                abstract_location_jsonl_count: 0,
                function_summary_constraint_count: 0,
                function_summary_constraint_jsonl_count: 0,
                function_summary_count: 0,
                function_summary_jsonl_count: 0,
                call_binding_count: 0,
                call_binding_jsonl_count: 0,
                diagnostic_count: 0,
                diagnostics_jsonl_count: 0,
                synthetic_cfg_count: 0,
                flow_edge_null_cfg_binding_count: 0,
                flow_edge_missing_tu_id_count: 0,
                flow_edge_missing_evidence_count: 0,
                cfg_element_missing_block_count: 0,
            }),
            artifacts,
        };
        let manifest_path = root.join("verified_pipeline_manifest.json");
        write_json_pretty_test(&manifest_path, &manifest);
        SealedFixture {
            root,
            manifest_path,
        }
    }

    fn artifact_map(outputs: &VerifiedFlowOutputPaths) -> BTreeMap<String, VerifiedArtifact> {
        [
            ("verify_report", outputs.verify_report.clone()),
            ("verified_tu_plan", outputs.verified_tu_plan.clone()),
            (
                "verified_compile_commands",
                outputs.verified_compile_commands.clone(),
            ),
            ("flow_manifest", outputs.flow_manifest.clone()),
            ("functions", outputs.flow_dir.join("functions.jsonl")),
            ("cfg_blocks", outputs.flow_dir.join("cfg_blocks.jsonl")),
            ("cfg_edges", outputs.flow_dir.join("cfg_edges.jsonl")),
            ("cfg_elements", outputs.flow_dir.join("cfg_elements.jsonl")),
            (
                "symbol_occurrences",
                outputs.flow_dir.join("symbol_occurrences.jsonl"),
            ),
            ("var_accesses", outputs.flow_dir.join("var_accesses.jsonl")),
            ("call_facts", outputs.flow_dir.join("call_facts.jsonl")),
            ("flow_edges", outputs.flow_dir.join("flow_edges.jsonl")),
            (
                "flow_diagnostics",
                outputs.flow_dir.join("diagnostics.jsonl"),
            ),
        ]
        .into_iter()
        .map(|(key, path)| {
            (
                key.to_string(),
                VerifiedArtifact {
                    sha256: sha256(&path),
                    bytes: Some(fs::metadata(&path).unwrap().len()),
                    row_count: if path.extension().and_then(|extension| extension.to_str())
                        == Some("jsonl")
                    {
                        Some(fs::read_to_string(&path).unwrap().lines().count())
                    } else {
                        None
                    },
                    path,
                },
            )
        })
        .collect()
    }

    fn test_range() -> serde_json::Value {
        json!({
            "start": {"line": 1, "column": 1, "offset": 0},
            "end": {"line": 1, "column": 4, "offset": 3}
        })
    }

    fn refresh_manifest_artifact(manifest_path: &Path, key: &str, path: &Path) {
        let mut manifest = serde_json::from_str::<VerifiedPipelineManifest>(
            &fs::read_to_string(manifest_path).unwrap(),
        )
        .unwrap();
        manifest.artifacts.insert(
            key.to_string(),
            VerifiedArtifact {
                sha256: sha256(path),
                bytes: Some(fs::metadata(path).unwrap().len()),
                row_count: if path.extension().and_then(|extension| extension.to_str())
                    == Some("jsonl")
                {
                    Some(fs::read_to_string(path).unwrap().lines().count())
                } else {
                    None
                },
                path: path.to_path_buf(),
            },
        );
        write_json_pretty_test(manifest_path, &manifest);
    }

    fn write_single_digest_keyset(path: &Path, occurrence_id: &str) {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"PGOKST1\0");
        bytes.extend_from_slice(&1_u64.to_le_bytes());
        bytes.extend_from_slice(&occurrence_digest(occurrence_id));
        fs::write(path, bytes).unwrap();
    }

    fn rewrite_compact_manifest_artifact_hash(
        manifest_path: &Path,
        artifact_key: &str,
        artifact_path: &Path,
        artifact_row_count: Option<usize>,
        occurrence_count: Option<usize>,
    ) {
        let mut value =
            serde_json::from_str::<serde_json::Value>(&fs::read_to_string(manifest_path).unwrap())
                .unwrap();
        if let Some(count) = occurrence_count {
            value["occurrence_count"] = json!(count);
        }
        value["artifacts"][artifact_key]["sha256"] = json!(sha256(artifact_path));
        value["artifacts"][artifact_key]["bytes"] =
            json!(fs::metadata(artifact_path).unwrap().len());
        value["artifacts"][artifact_key]["row_count"] = match artifact_row_count {
            Some(count) => json!(count),
            None => serde_json::Value::Null,
        };
        fs::write(manifest_path, serde_json::to_string_pretty(&value).unwrap()).unwrap();
    }

    fn write_json_pretty_test<T: Serialize>(path: &Path, value: &T) {
        fs::write(path, serde_json::to_string_pretty(value).unwrap()).unwrap();
    }

    fn write_jsonl_test(path: &Path, values: &[Value]) {
        let mut contents = String::new();
        for value in values {
            contents.push_str(&serde_json::to_string(value).unwrap());
            contents.push('\n');
        }
        fs::write(path, contents).unwrap();
    }

    fn sha256(path: &Path) -> String {
        format!("{:x}", Sha256::digest(fs::read(path).unwrap()))
    }

    fn tempfile_dir(name: &str) -> PathBuf {
        let mut dir = std::env::temp_dir();
        dir.push(format!(
            "{name}-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }
}
