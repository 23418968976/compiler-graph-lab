use crate::trace_graph::{
    TraceGraphManifest, TraceGraphOutputPaths, TraceGraphStatus, TRACE_GRAPH_SCHEMA_VERSION,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::error::Error;
use std::fmt;
use std::fs;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const TRACE_RUN_SCHEMA_VERSION: u32 = 1;
const TRACE_BINARY_FORMAT_VERSION: u32 = 1;
const TRACE_BINARY_MAGIC: &[u8; 4] = b"CGTG";
const TRACE_BINARY_ENDIAN_LITTLE: u32 = 1;
const TRACE_BINARY_VARIABLE_RECORD_SIZE: u32 = 0;
const TRACE_NODE_RECORD_KIND: u32 = 1;
const TRACE_EDGE_RECORD_KIND: u32 = 2;
const TRACE_CFG_LINK_RECORD_KIND: u32 = 3;
const TRACE_CALLSITE_RECORD_KIND: u32 = 4;
const TRACE_CALL_ARGUMENT_RECORD_KIND: u32 = 5;
const TRACE_CALL_RESOLUTION_RECORD_KIND: u32 = 6;
const TRACE_BINARY_HEADER_LEN: usize = 92;
const TRACE_UNKNOWN_ORDINAL: u64 = u64::MAX;
const TRACE_NODE_TABLE_SCHEMA: &str =
    "trace_node_table_v1:ordinal:u64,kind:u8,node_id:str,primary_id:optional_str";
const TRACE_EDGE_TABLE_SCHEMA: &str =
    "trace_edge_table_v1:edge_ordinal:u64,from_ordinal:u64,to_ordinal:u64,kind:u8,payload_ref:optional_str";
const TRACE_CFG_LINK_TABLE_SCHEMA: &str =
    "trace_cfg_link_table_v1:cfg_element_ordinal:u64,cfg_block_ordinal:u64,function_ordinal:u64,tu_id_or_unknown:u64,source_file_hash_ordinal:u64,line:u32,column:u32,flags:u32";
const TRACE_CALLSITE_TABLE_SCHEMA: &str =
    "trace_callsite_table_v1:callsite_ordinal:u64,cfg_element_ordinal:u64,function_ordinal:u64,tu_id_or_unknown:u64,arg_start:u64,arg_count:u32,resolution_start:u64,resolution_count:u32,flags:u32";
const TRACE_CALL_ARGUMENT_TABLE_SCHEMA: &str =
    "trace_call_argument_table_v1:callsite_ordinal:u64,arg_index:u32,occurrence_ordinal:u64,flags:u32";
const TRACE_CALL_RESOLUTION_TABLE_SCHEMA: &str =
    "trace_call_resolution_table_v1:callsite_ordinal:u64,target_kind:u32,target_ordinal:u64,reason:u32,flags:u32";
const TRACE_CFG_LINK_RECORD_SIZE: u32 = 52;
const TRACE_CALLSITE_RECORD_SIZE: u32 = 60;
const TRACE_CALL_ARGUMENT_RECORD_SIZE: u32 = 24;
const TRACE_CALL_RESOLUTION_RECORD_SIZE: u32 = 28;
const TRACE_FLAG_HAS_CFG_ELEMENT: u32 = 1 << 0;
const TRACE_FLAG_HAS_CFG_BLOCK: u32 = 1 << 1;
const TRACE_FLAG_HAS_FUNCTION: u32 = 1 << 2;
const TRACE_FLAG_HAS_TU: u32 = 1 << 3;
const TRACE_FLAG_HAS_SOURCE_SPAN: u32 = 1 << 4;
const TRACE_CALL_TARGET_FUNCTION: u32 = 1;
const TRACE_CALL_TARGET_BOUNDARY: u32 = 2;
const TRACE_CALL_REASON_DIRECT: u32 = 1;
const TRACE_CALL_REASON_MISSING_CALLEE_USR: u32 = 2;
const TRACE_CALL_REASON_EXTERNAL_OR_UNINDEXED: u32 = 3;
const TRACE_CALL_REASON_BUILTIN_OR_INTRINSIC: u32 = 4;
const TRACE_CALL_REASON_STDLIB_OR_TEMPLATE_LIKE: u32 = 5;
const TRACE_PATH_MODE: &str = "single_bfs_predecessor_path";
const TRACE_RUN_BUF_CAPACITY: usize = 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceRunRequest {
    pub trace_graph_manifest: PathBuf,
    pub out_dir: PathBuf,
    pub start: TraceStart,
    pub direction: TraceDirection,
    pub limits: TraceRunLimits,
    pub filters: TraceRunFilters,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TraceStart {
    NodeOrdinal(usize),
    NodeId(String),
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TraceDirection {
    Forward,
    Backward,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct TraceRunLimits {
    pub max_depth: usize,
    pub max_nodes: usize,
    pub max_edges: usize,
    pub timeout_ms: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TraceRunFilters {
    pub traversal: TraceTraversalFilters,
    pub output: TraceOutputFilters,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TraceTraversalFilters {
    pub allowed_edge_kinds: Option<Vec<String>>,
    pub allowed_node_kinds: Option<Vec<String>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TraceOutputFilters {
    pub node_kinds: Option<Vec<String>>,
    pub edge_kinds: Option<Vec<String>>,
}

impl TraceRunFilters {
    fn normalized(mut self, diagnostics: &mut Vec<TraceRunDiagnostic>) -> Self {
        self.traversal.allowed_edge_kinds = normalize_kind_filter(
            self.traversal.allowed_edge_kinds,
            TraceKindDomain::Edge,
            diagnostics,
        );
        self.traversal.allowed_node_kinds = normalize_kind_filter(
            self.traversal.allowed_node_kinds,
            TraceKindDomain::Node,
            diagnostics,
        );
        self.output.node_kinds =
            normalize_kind_filter(self.output.node_kinds, TraceKindDomain::Node, diagnostics);
        self.output.edge_kinds =
            normalize_kind_filter(self.output.edge_kinds, TraceKindDomain::Edge, diagnostics);
        self
    }

    fn allowed_edge_codes(&self) -> Option<HashSet<u8>> {
        self.traversal.allowed_edge_kinds.as_ref().map(|kinds| {
            kinds
                .iter()
                .filter_map(|kind| trace_edge_code_from_kind(kind))
                .collect()
        })
    }

    fn output_node_codes(&self) -> Option<HashSet<u8>> {
        self.output.node_kinds.as_ref().map(|kinds| {
            kinds
                .iter()
                .filter_map(|kind| trace_node_code_from_kind(kind))
                .collect()
        })
    }

    fn output_edge_codes(&self) -> Option<HashSet<u8>> {
        self.output.edge_kinds.as_ref().map(|kinds| {
            kinds
                .iter()
                .filter_map(|kind| trace_edge_code_from_kind(kind))
                .collect()
        })
    }
}

#[derive(Clone, Copy)]
enum TraceKindDomain {
    Node,
    Edge,
}

fn normalize_kind_filter(
    kinds: Option<Vec<String>>,
    domain: TraceKindDomain,
    diagnostics: &mut Vec<TraceRunDiagnostic>,
) -> Option<Vec<String>> {
    let Some(kinds) = kinds else {
        return None;
    };
    let mut normalized = Vec::new();
    let mut seen = HashSet::new();
    for kind in kinds {
        let kind = kind.trim().to_string();
        if kind.is_empty() {
            continue;
        }
        let valid = match domain {
            TraceKindDomain::Node => trace_node_code_from_kind(&kind).is_some(),
            TraceKindDomain::Edge => trace_edge_code_from_kind(&kind).is_some(),
        };
        if !valid {
            diagnostics.push(TraceRunDiagnostic::user(
                "invalid_filter_kind",
                format!("invalid trace filter kind `{kind}`"),
            ));
            continue;
        }
        if seen.insert(kind.clone()) {
            normalized.push(kind);
        }
    }
    (!normalized.is_empty()).then_some(normalized)
}

impl Default for TraceRunLimits {
    fn default() -> Self {
        Self {
            max_depth: 32,
            max_nodes: 10_000,
            max_edges: 50_000,
            timeout_ms: 5_000,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TraceRunOutputPaths {
    pub manifest: PathBuf,
    pub reached_nodes: PathBuf,
    pub reached_edges: PathBuf,
    pub paths: PathBuf,
    pub diagnostics: PathBuf,
}

impl TraceRunOutputPaths {
    pub fn under(out_dir: &Path) -> Self {
        Self {
            manifest: out_dir.join("trace_run_manifest.json"),
            reached_nodes: out_dir.join("reached_nodes.jsonl"),
            reached_edges: out_dir.join("reached_edges.jsonl"),
            paths: out_dir.join("paths.jsonl"),
            diagnostics: out_dir.join("diagnostics.jsonl"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TraceRunOutput {
    pub manifest: TraceRunManifest,
    pub outputs: TraceRunOutputPaths,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TraceRunManifest {
    pub schema_version: u32,
    pub run_type: String,
    pub status: TraceRunStatus,
    pub failure_reason: Option<String>,
    pub path_mode: String,
    pub input_trace_graph_manifest: PathBuf,
    pub input_trace_graph_manifest_sha256: String,
    pub outputs: TraceRunOutputPaths,
    pub start: TraceRunStartResolution,
    pub start_ordinal: Option<usize>,
    pub start_node_id: Option<String>,
    pub direction: TraceDirection,
    pub limits: TraceRunLimits,
    pub filters: TraceRunFilters,
    pub filter_result_reason: Option<String>,
    pub stopped_by: Option<String>,
    pub node_count: usize,
    pub edge_count: usize,
    pub reached_node_count: usize,
    pub reached_edge_count: usize,
    pub path_count: usize,
    pub diagnostics_count: usize,
    pub structural_diagnostic_count: usize,
    pub user_diagnostic_count: usize,
    pub limit_diagnostic_count: usize,
    pub explanation_degraded_count: usize,
    pub phase_timings: Vec<TraceRunPhaseTiming>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TraceRunStartResolution {
    pub input_kind: String,
    pub input_value: String,
    pub resolved_node_ordinal: Option<usize>,
    pub resolved_node_id: Option<String>,
    pub resolved_alias_node_id: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TraceRunStatus {
    Succeeded,
    SucceededWithLimit,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TraceRunPhaseTiming {
    pub phase: String,
    pub duration_ms: u64,
}

impl TraceRunPhaseTiming {
    fn from_elapsed(phase: impl Into<String>, started: Instant) -> Self {
        Self {
            phase: phase.into(),
            duration_ms: started.elapsed().as_millis() as u64,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TraceRunDiagnostic {
    pub severity: String,
    pub category: String,
    pub kind: String,
    pub message: String,
}

impl TraceRunDiagnostic {
    fn structural(kind: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            severity: "error".to_string(),
            category: "structural_error".to_string(),
            kind: kind.into(),
            message: message.into(),
        }
    }

    fn user(kind: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            severity: "error".to_string(),
            category: "user_error".to_string(),
            kind: kind.into(),
            message: message.into(),
        }
    }

    fn limit(kind: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            severity: "info".to_string(),
            category: "limit".to_string(),
            kind: kind.into(),
            message: message.into(),
        }
    }

    fn explanation_degraded(kind: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            severity: "warning".to_string(),
            category: "explanation_degraded".to_string(),
            kind: kind.into(),
            message: message.into(),
        }
    }
}

#[derive(Debug)]
pub enum TraceRunError {
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    Json {
        path: PathBuf,
        source: serde_json::Error,
    },
    JsonValue(serde_json::Error),
    InvalidArtifact(String),
    Gate {
        diagnostics: Vec<TraceRunDiagnostic>,
    },
}

impl TraceRunError {
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Gate { .. } => 52,
            Self::Io { .. } | Self::Json { .. } | Self::JsonValue(_) | Self::InvalidArtifact(_) => {
                50
            }
        }
    }
}

impl fmt::Display for TraceRunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, source } => write!(f, "{}: {}", path.display(), source),
            Self::Json { path, source } => write!(f, "{}: {}", path.display(), source),
            Self::JsonValue(source) => write!(f, "trace runner JSON error: {source}"),
            Self::InvalidArtifact(message) => write!(f, "trace runner invalid artifact: {message}"),
            Self::Gate { diagnostics } => {
                let first = diagnostics
                    .first()
                    .map(|diagnostic| diagnostic.message.as_str())
                    .unwrap_or("trace runner gate failed");
                write!(f, "{first}")
            }
        }
    }
}

impl Error for TraceRunError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Json { source, .. } => Some(source),
            Self::JsonValue(source) => Some(source),
            Self::InvalidArtifact(_) | Self::Gate { .. } => None,
        }
    }
}

pub fn run_trace(request: &TraceRunRequest) -> Result<TraceRunOutput, TraceRunError> {
    let total_started = Instant::now();
    fs::create_dir_all(&request.out_dir).map_err(|source| TraceRunError::Io {
        path: request.out_dir.clone(),
        source,
    })?;
    let outputs = TraceRunOutputPaths::under(&request.out_dir);
    let input_trace_graph_manifest_sha256 = file_sha256(&request.trace_graph_manifest)?;
    let mut diagnostics = Vec::new();
    let mut phase_timings = Vec::new();
    let filters = request.filters.clone().normalized(&mut diagnostics);

    let phase_started = Instant::now();
    let trace_manifest = read_json::<TraceGraphManifest>(&request.trace_graph_manifest)?;
    phase_timings.push(TraceRunPhaseTiming::from_elapsed(
        "read_trace_graph_manifest",
        phase_started,
    ));

    validate_trace_manifest(&trace_manifest, &mut diagnostics);
    if request.limits.max_nodes == 0 {
        diagnostics.push(TraceRunDiagnostic::user(
            "invalid_max_nodes",
            "max_nodes must be greater than zero",
        ));
    }

    if has_failure_diagnostics(&diagnostics) {
        return write_trace_run_failure(
            request,
            &outputs,
            input_trace_graph_manifest_sha256,
            phase_timings,
            diagnostics,
        );
    };

    let phase_started = Instant::now();
    if let Some(compact_manifest) = trace_manifest
        .trace_compact_manifest
        .as_ref()
        .or(Some(&trace_manifest.outputs.compact.manifest))
    {
        if compact_manifest.exists() {
            let compact: crate::trace_graph::TraceCompactManifest = read_json(compact_manifest)?;
            if compact.schema_version != TRACE_GRAPH_SCHEMA_VERSION {
                diagnostics.push(TraceRunDiagnostic::structural(
                    "unsupported_trace_compact_schema",
                    format!(
                        "expected compact schema_version {}, got {}",
                        TRACE_GRAPH_SCHEMA_VERSION, compact.schema_version
                    ),
                ));
            }
            if compact.output_mode != "compact" {
                diagnostics.push(TraceRunDiagnostic::structural(
                    "unsupported_trace_compact_mode",
                    format!("expected compact output_mode, got {}", compact.output_mode),
                ));
            }
        } else {
            diagnostics.push(TraceRunDiagnostic::explanation_degraded(
                "missing_trace_compact_manifest",
                format!(
                    "compact manifest is missing at {}",
                    compact_manifest.display()
                ),
            ));
        }
    }
    phase_timings.push(TraceRunPhaseTiming::from_elapsed(
        "validate_trace_run_inputs",
        phase_started,
    ));

    if has_failure_diagnostics(&diagnostics) {
        return write_trace_run_failure(
            request,
            &outputs,
            input_trace_graph_manifest_sha256,
            phase_timings,
            diagnostics,
        );
    }

    let phase_started = Instant::now();
    let graph = match TraceCoreGraph::read(&trace_manifest.outputs) {
        Ok(graph) => graph,
        Err(error) => {
            diagnostics.push(TraceRunDiagnostic::structural(
                "trace_core_graph_unreadable",
                error.to_string(),
            ));
            return write_trace_run_failure(
                request,
                &outputs,
                input_trace_graph_manifest_sha256,
                phase_timings,
                diagnostics,
            );
        }
    };
    phase_timings.push(TraceRunPhaseTiming::from_elapsed(
        "load_trace_core_graph",
        phase_started,
    ));

    let Some(start_ordinal) = resolve_start(&request.start, &graph, &mut diagnostics) else {
        return write_trace_run_failure(
            request,
            &outputs,
            input_trace_graph_manifest_sha256,
            phase_timings,
            diagnostics,
        );
    };

    let phase_started = Instant::now();
    let flow_edges_path = trace_manifest
        .used_artifacts
        .get("flow_edges")
        .map(|artifact| artifact.path.as_path());
    let explanation = TraceExplanationIndex::read(
        &trace_manifest.outputs,
        &graph,
        flow_edges_path,
        &mut diagnostics,
    );
    phase_timings.push(TraceRunPhaseTiming::from_elapsed(
        "load_trace_explanation_index",
        phase_started,
    ));

    let phase_started = Instant::now();
    let allowed_edge_codes = filters.allowed_edge_codes();
    let traversal = trace_bfs(
        &graph,
        start_ordinal,
        request.direction,
        request.limits,
        allowed_edge_codes.as_ref(),
    );
    phase_timings.push(TraceRunPhaseTiming::from_elapsed(
        "run_bounded_bfs",
        phase_started,
    ));
    for limit in &traversal.limits_hit {
        diagnostics.push(TraceRunDiagnostic::limit(
            limit.kind(),
            limit.message(request.limits),
        ));
    }
    let status = if traversal.limits_hit.is_empty() {
        TraceRunStatus::Succeeded
    } else {
        TraceRunStatus::SucceededWithLimit
    };

    let phase_started = Instant::now();
    write_trace_run_rows(&outputs, &graph, &explanation, &traversal, &filters)?;
    let diagnostics_stats = write_diagnostics(&outputs.diagnostics, &diagnostics)?;
    phase_timings.push(TraceRunPhaseTiming::from_elapsed(
        "write_trace_run_outputs",
        phase_started,
    ));
    let filter_result_reason = traversal_filter_result_reason(&filters, &traversal);

    let mut manifest = TraceRunManifest {
        schema_version: TRACE_RUN_SCHEMA_VERSION,
        run_type: "compact_trace_runner".to_string(),
        status,
        failure_reason: None,
        path_mode: TRACE_PATH_MODE.to_string(),
        input_trace_graph_manifest: request.trace_graph_manifest.clone(),
        input_trace_graph_manifest_sha256,
        outputs: outputs.clone(),
        start: resolved_start_resolution(&request.start, start_ordinal, &graph),
        start_ordinal: Some(start_ordinal),
        start_node_id: Some(
            graph.nodes[start_ordinal]
                .as_ref()
                .expect("resolved start node must exist")
                .node_id
                .clone(),
        ),
        direction: request.direction,
        limits: request.limits,
        filters,
        filter_result_reason,
        stopped_by: traversal
            .limits_hit
            .first()
            .map(|limit| limit.stopped_by().to_string()),
        node_count: graph.nodes.iter().filter(|node| node.is_some()).count(),
        edge_count: graph.edges.iter().filter(|edge| edge.is_some()).count(),
        reached_node_count: traversal.reached_order.len(),
        reached_edge_count: traversal.reached_edge_order.len(),
        path_count: traversal.reached_order.len(),
        diagnostics_count: diagnostics.len(),
        structural_diagnostic_count: diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.category == "structural_error")
            .count(),
        user_diagnostic_count: diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.category == "user_error")
            .count(),
        limit_diagnostic_count: diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.category == "limit")
            .count(),
        explanation_degraded_count: diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.category == "explanation_degraded")
            .count(),
        phase_timings,
    };
    manifest.phase_timings.push(TraceRunPhaseTiming {
        phase: "total".to_string(),
        duration_ms: total_started.elapsed().as_millis() as u64,
    });
    write_json_pretty(&outputs.manifest, &manifest)?;
    let _ = diagnostics_stats;

    Ok(TraceRunOutput { manifest, outputs })
}

fn validate_trace_manifest(
    manifest: &TraceGraphManifest,
    diagnostics: &mut Vec<TraceRunDiagnostic>,
) {
    if manifest.schema_version != TRACE_GRAPH_SCHEMA_VERSION {
        diagnostics.push(TraceRunDiagnostic::structural(
            "unsupported_trace_graph_schema",
            format!(
                "expected Trace Graph schema_version {}, got {}",
                TRACE_GRAPH_SCHEMA_VERSION, manifest.schema_version
            ),
        ));
    }
    if manifest.status != TraceGraphStatus::Succeeded {
        diagnostics.push(TraceRunDiagnostic::structural(
            "trace_graph_not_succeeded",
            "Trace Runner requires a succeeded Trace Graph manifest",
        ));
    }
    if manifest.blocking_defect_count != 0 {
        diagnostics.push(TraceRunDiagnostic::structural(
            "trace_graph_has_blocking_defects",
            format!(
                "Trace Graph manifest records {} blocking defects",
                manifest.blocking_defect_count
            ),
        ));
    }
    if manifest.unanchored_component_count != 0 {
        diagnostics.push(TraceRunDiagnostic::structural(
            "trace_graph_has_unanchored_components",
            format!(
                "Trace Graph manifest records {} unanchored components",
                manifest.unanchored_component_count
            ),
        ));
    }
    if manifest.diagnostics_count != 0 {
        diagnostics.push(TraceRunDiagnostic::structural(
            "trace_graph_has_diagnostics",
            format!(
                "Trace Graph manifest records {} diagnostics",
                manifest.diagnostics_count
            ),
        ));
    }
}

fn has_failure_diagnostics(diagnostics: &[TraceRunDiagnostic]) -> bool {
    diagnostics.iter().any(|diagnostic| {
        diagnostic.category == "structural_error" || diagnostic.category == "user_error"
    })
}

fn resolve_start(
    start: &TraceStart,
    graph: &TraceCoreGraph,
    diagnostics: &mut Vec<TraceRunDiagnostic>,
) -> Option<usize> {
    match start {
        TraceStart::NodeOrdinal(start_ordinal) => {
            if *start_ordinal < graph.nodes.len() && graph.nodes[*start_ordinal].is_some() {
                Some(*start_ordinal)
            } else {
                diagnostics.push(TraceRunDiagnostic::user(
                    "start_node_not_found",
                    format!("start node ordinal {start_ordinal} is not present in node table"),
                ));
                None
            }
        }
        TraceStart::NodeId(node_id) => {
            if !is_supported_trace_node_id(node_id) {
                diagnostics.push(TraceRunDiagnostic::user(
                    "invalid_node_id",
                    format!(
                        "unsupported trace node id `{node_id}`; expected function:<id>, cfg_block:<id>, cfg_element:<id>, occurrence:<ordinal>, callsite:<id>, or callee_boundary:<id>"
                    ),
                ));
                return None;
            }
            if let Some(start_ordinal) = graph.node_ordinal_by_id(node_id) {
                Some(start_ordinal)
            } else {
                diagnostics.push(TraceRunDiagnostic::user(
                    "start_node_not_found",
                    format!("start node id `{node_id}` is not present in node table"),
                ));
                None
            }
        }
    }
}

fn is_supported_trace_node_id(node_id: &str) -> bool {
    let Some((prefix, suffix)) = node_id.split_once(':') else {
        return false;
    };
    if suffix.is_empty() {
        return false;
    }
    matches!(
        prefix,
        "function" | "cfg_block" | "cfg_element" | "occurrence" | "callsite" | "callee_boundary"
    )
}

fn trace_node_kind_alias(node_id: &str) -> Option<(u8, usize)> {
    let (prefix, suffix) = node_id.split_once(':')?;
    let local_ordinal = suffix.parse::<usize>().ok()?;
    let kind = match prefix {
        "function" => 1,
        "cfg_block" => 2,
        "cfg_element" => 3,
        "occurrence" => 4,
        "callsite" => 5,
        "callee_boundary" => 6,
        _ => return None,
    };
    Some((kind, local_ordinal))
}

fn requested_start_ordinal(start: &TraceStart) -> Option<usize> {
    match start {
        TraceStart::NodeOrdinal(ordinal) => Some(*ordinal),
        TraceStart::NodeId(_) => None,
    }
}

fn requested_start_node_id(start: &TraceStart) -> Option<String> {
    match start {
        TraceStart::NodeOrdinal(_) => None,
        TraceStart::NodeId(node_id) => Some(node_id.clone()),
    }
}

fn unresolved_start_resolution(start: &TraceStart) -> TraceRunStartResolution {
    let (input_kind, input_value) = match start {
        TraceStart::NodeOrdinal(ordinal) => ("ordinal", ordinal.to_string()),
        TraceStart::NodeId(node_id) => ("node_id", node_id.clone()),
    };
    TraceRunStartResolution {
        input_kind: input_kind.to_string(),
        input_value,
        resolved_node_ordinal: None,
        resolved_node_id: None,
        resolved_alias_node_id: None,
    }
}

fn resolved_start_resolution(
    start: &TraceStart,
    resolved_ordinal: usize,
    graph: &TraceCoreGraph,
) -> TraceRunStartResolution {
    let mut resolution = unresolved_start_resolution(start);
    resolution.resolved_node_ordinal = Some(resolved_ordinal);
    resolution.resolved_node_id = graph
        .node(resolved_ordinal)
        .map(|node| node.node_id.clone());
    resolution.resolved_alias_node_id = graph.node_alias(resolved_ordinal).map(str::to_string);
    resolution
}

fn write_trace_run_failure(
    request: &TraceRunRequest,
    outputs: &TraceRunOutputPaths,
    input_trace_graph_manifest_sha256: String,
    mut phase_timings: Vec<TraceRunPhaseTiming>,
    diagnostics: Vec<TraceRunDiagnostic>,
) -> Result<TraceRunOutput, TraceRunError> {
    write_empty_jsonl(&outputs.reached_nodes)?;
    write_empty_jsonl(&outputs.reached_edges)?;
    write_empty_jsonl(&outputs.paths)?;
    write_diagnostics(&outputs.diagnostics, &diagnostics)?;
    phase_timings.push(TraceRunPhaseTiming {
        phase: "total".to_string(),
        duration_ms: 0,
    });
    let manifest = TraceRunManifest {
        schema_version: TRACE_RUN_SCHEMA_VERSION,
        run_type: "compact_trace_runner".to_string(),
        status: TraceRunStatus::Failed,
        failure_reason: diagnostics
            .first()
            .map(|diagnostic| diagnostic.message.clone()),
        path_mode: TRACE_PATH_MODE.to_string(),
        input_trace_graph_manifest: request.trace_graph_manifest.clone(),
        input_trace_graph_manifest_sha256,
        outputs: outputs.clone(),
        start: unresolved_start_resolution(&request.start),
        start_ordinal: requested_start_ordinal(&request.start),
        start_node_id: requested_start_node_id(&request.start),
        direction: request.direction,
        limits: request.limits,
        filters: request.filters.clone(),
        filter_result_reason: None,
        stopped_by: None,
        node_count: 0,
        edge_count: 0,
        reached_node_count: 0,
        reached_edge_count: 0,
        path_count: 0,
        diagnostics_count: diagnostics.len(),
        structural_diagnostic_count: diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.category == "structural_error")
            .count(),
        user_diagnostic_count: diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.category == "user_error")
            .count(),
        limit_diagnostic_count: diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.category == "limit")
            .count(),
        explanation_degraded_count: diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.category == "explanation_degraded")
            .count(),
        phase_timings,
    };
    write_json_pretty(&outputs.manifest, &manifest)?;
    Err(TraceRunError::Gate { diagnostics })
}

#[derive(Debug, Clone)]
struct TraceCoreGraph {
    nodes: Vec<Option<TraceNodeRow>>,
    edges: Vec<Option<TraceEdgeRow>>,
    node_id_to_ordinal: HashMap<String, usize>,
    kind_local_ordinal_to_node_ordinal: HashMap<(u8, usize), usize>,
    node_aliases: Vec<Option<String>>,
    forward_adj: Vec<Vec<usize>>,
    backward_adj: Vec<Vec<usize>>,
}

impl TraceCoreGraph {
    fn read(outputs: &TraceGraphOutputPaths) -> Result<Self, TraceRunError> {
        let nodes = read_node_table(&outputs.compact.node_table_bin)?;
        let edges = read_edge_table(&outputs.compact.edge_table_bin)?;
        let node_count = nodes.len();
        let mut node_id_to_ordinal = HashMap::with_capacity(node_count);
        let mut kind_counts = HashMap::<u8, usize>::new();
        let mut kind_local_ordinal_to_node_ordinal = HashMap::with_capacity(node_count);
        let mut node_aliases = vec![None; node_count];
        for node in nodes.iter().flatten() {
            if node_id_to_ordinal
                .insert(node.node_id.clone(), node.ordinal)
                .is_some()
            {
                return Err(TraceRunError::InvalidArtifact(format!(
                    "duplicate node id `{}` in node table",
                    node.node_id
                )));
            }
            let local_ordinal = kind_counts.entry(node.kind).or_insert(0);
            kind_local_ordinal_to_node_ordinal.insert((node.kind, *local_ordinal), node.ordinal);
            node_aliases[node.ordinal] = Some(format!(
                "{}:{local_ordinal}",
                trace_node_kind_from_code(node.kind).unwrap_or("unknown")
            ));
            *local_ordinal += 1;
        }
        let mut forward_adj = vec![Vec::new(); node_count];
        let mut backward_adj = vec![Vec::new(); node_count];
        for edge in &edges {
            let Some(edge) = edge.as_ref() else {
                continue;
            };
            if edge.from_ordinal >= node_count || edge.to_ordinal >= node_count {
                return Err(TraceRunError::InvalidArtifact(format!(
                    "edge {} endpoint out of range: {} -> {}, node_count {}",
                    edge.edge_ordinal, edge.from_ordinal, edge.to_ordinal, node_count
                )));
            }
            if nodes[edge.from_ordinal].is_none() || nodes[edge.to_ordinal].is_none() {
                return Err(TraceRunError::InvalidArtifact(format!(
                    "edge {} endpoint references missing node: {} -> {}",
                    edge.edge_ordinal, edge.from_ordinal, edge.to_ordinal
                )));
            }
            forward_adj[edge.from_ordinal].push(edge.edge_ordinal);
            backward_adj[edge.to_ordinal].push(edge.edge_ordinal);
        }
        Ok(Self {
            nodes,
            edges,
            node_id_to_ordinal,
            kind_local_ordinal_to_node_ordinal,
            node_aliases,
            forward_adj,
            backward_adj,
        })
    }

    fn node_ordinal_by_id(&self, node_id: &str) -> Option<usize> {
        self.node_id_to_ordinal.get(node_id).copied().or_else(|| {
            let (kind, local_ordinal) = trace_node_kind_alias(node_id)?;
            self.kind_local_ordinal_to_node_ordinal
                .get(&(kind, local_ordinal))
                .copied()
        })
    }

    fn node(&self, ordinal: usize) -> Option<&TraceNodeRow> {
        self.nodes.get(ordinal).and_then(|node| node.as_ref())
    }

    fn node_alias(&self, ordinal: usize) -> Option<&str> {
        self.node_aliases
            .get(ordinal)
            .and_then(|alias| alias.as_deref())
    }
}

#[derive(Debug, Clone)]
struct TraceNodeRow {
    ordinal: usize,
    kind: u8,
    node_id: String,
    primary_id: Option<String>,
}

#[derive(Debug, Clone)]
struct TraceEdgeRow {
    edge_ordinal: usize,
    from_ordinal: usize,
    to_ordinal: usize,
    kind: u8,
    payload_ref: Option<String>,
}

#[derive(Debug, Clone)]
struct CfgLinkRow {
    cfg_element_ordinal: u64,
    cfg_block_ordinal: u64,
    function_ordinal: u64,
    tu_id_or_unknown: u64,
    _source_file_hash_ordinal: u64,
    line: u32,
    column: u32,
    flags: u32,
}

#[derive(Debug, Clone)]
struct CallsiteRow {
    callsite_ordinal: u64,
    cfg_element_ordinal: u64,
    _function_ordinal: u64,
    _tu_id_or_unknown: u64,
    _arg_start: u64,
    _arg_count: u32,
    _resolution_start: u64,
    _resolution_count: u32,
    flags: u32,
}

#[derive(Debug, Clone)]
struct CallArgumentRow {
    _callsite_ordinal: u64,
    arg_index: u32,
    _occurrence_ordinal: u64,
    _flags: u32,
}

#[derive(Debug, Clone)]
struct CallResolutionRow {
    callsite_ordinal: u64,
    target_kind: u32,
    target_ordinal: u64,
    reason: u32,
    _flags: u32,
}

#[derive(Debug, Clone, Deserialize)]
struct OccurrenceTraceIndexRow {
    node_ordinal: usize,
    occurrence_ordinal: u64,
}

#[derive(Debug, Clone, Deserialize)]
struct BoundaryIndexRow {
    node_ordinal: usize,
    reason: String,
}

#[derive(Debug, Clone, Copy)]
struct ReachState {
    depth: usize,
    predecessor_node: Option<usize>,
    predecessor_edge: Option<usize>,
}

#[derive(Debug)]
struct TraversalResult {
    reached: Vec<Option<ReachState>>,
    reached_order: Vec<usize>,
    reached_edge_order: Vec<usize>,
    limits_hit: Vec<TraceLimit>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum TraceLimit {
    MaxDepth,
    MaxNodes,
    MaxEdges,
    Timeout,
}

impl TraceLimit {
    fn kind(self) -> &'static str {
        match self {
            Self::MaxDepth => "max_depth_reached",
            Self::MaxNodes => "max_nodes_reached",
            Self::MaxEdges => "max_edges_reached",
            Self::Timeout => "timeout_reached",
        }
    }

    fn stopped_by(self) -> &'static str {
        match self {
            Self::MaxDepth => "max_depth",
            Self::MaxNodes => "max_nodes",
            Self::MaxEdges => "max_edges",
            Self::Timeout => "timeout",
        }
    }

    fn message(self, limits: TraceRunLimits) -> String {
        match self {
            Self::MaxDepth => format!("trace stopped at max_depth {}", limits.max_depth),
            Self::MaxNodes => format!("trace stopped at max_nodes {}", limits.max_nodes),
            Self::MaxEdges => format!("trace stopped at max_edges {}", limits.max_edges),
            Self::Timeout => format!("trace stopped at timeout_ms {}", limits.timeout_ms),
        }
    }
}

fn trace_bfs(
    graph: &TraceCoreGraph,
    start: usize,
    direction: TraceDirection,
    limits: TraceRunLimits,
    allowed_edge_codes: Option<&HashSet<u8>>,
) -> TraversalResult {
    let started = Instant::now();
    let timeout = Duration::from_millis(limits.timeout_ms);
    let mut reached = vec![None; graph.nodes.len()];
    let mut reached_order = Vec::new();
    let mut reached_edge_order = Vec::new();
    let mut seen_edges = HashSet::new();
    let mut limits_hit = Vec::<TraceLimit>::new();
    let mut queue = VecDeque::new();

    reached[start] = Some(ReachState {
        depth: 0,
        predecessor_node: None,
        predecessor_edge: None,
    });
    reached_order.push(start);
    queue.push_back(start);

    while let Some(node) = queue.pop_front() {
        if limits.timeout_ms == 0 || started.elapsed() >= timeout {
            push_limit_once(&mut limits_hit, TraceLimit::Timeout);
            break;
        }
        let depth = reached[node].as_ref().map(|state| state.depth).unwrap_or(0);
        let adjacency = match direction {
            TraceDirection::Forward => &graph.forward_adj[node],
            TraceDirection::Backward => &graph.backward_adj[node],
        };
        if depth >= limits.max_depth {
            if adjacency.iter().any(|edge_ordinal| {
                graph.edges[*edge_ordinal]
                    .as_ref()
                    .is_some_and(|edge| edge_kind_allowed(edge, allowed_edge_codes))
            }) {
                push_limit_once(&mut limits_hit, TraceLimit::MaxDepth);
            }
            continue;
        }
        for edge_ordinal in adjacency {
            let edge = graph.edges[*edge_ordinal]
                .as_ref()
                .expect("adjacency only contains existing edges");
            if !edge_kind_allowed(edge, allowed_edge_codes) {
                continue;
            }
            if reached_edge_order.len() >= limits.max_edges {
                push_limit_once(&mut limits_hit, TraceLimit::MaxEdges);
                break;
            }
            if seen_edges.insert(*edge_ordinal) {
                reached_edge_order.push(*edge_ordinal);
            }
            let next = match direction {
                TraceDirection::Forward => edge.to_ordinal,
                TraceDirection::Backward => edge.from_ordinal,
            };
            if reached[next].is_none() {
                if reached_order.len() >= limits.max_nodes {
                    push_limit_once(&mut limits_hit, TraceLimit::MaxNodes);
                    break;
                }
                reached[next] = Some(ReachState {
                    depth: depth + 1,
                    predecessor_node: Some(node),
                    predecessor_edge: Some(*edge_ordinal),
                });
                reached_order.push(next);
                queue.push_back(next);
            }
            if limits.timeout_ms == 0 || started.elapsed() >= timeout {
                push_limit_once(&mut limits_hit, TraceLimit::Timeout);
                break;
            }
        }
        if limits_hit.iter().any(|limit| {
            matches!(
                limit,
                TraceLimit::MaxNodes | TraceLimit::MaxEdges | TraceLimit::Timeout
            )
        }) {
            break;
        }
    }

    TraversalResult {
        reached,
        reached_order,
        reached_edge_order,
        limits_hit,
    }
}

fn edge_kind_allowed(edge: &TraceEdgeRow, allowed_edge_codes: Option<&HashSet<u8>>) -> bool {
    allowed_edge_codes
        .map(|allowed| allowed.contains(&edge.kind))
        .unwrap_or(true)
}

fn traversal_filter_result_reason(
    filters: &TraceRunFilters,
    traversal: &TraversalResult,
) -> Option<String> {
    if filters.traversal.allowed_edge_kinds.is_some() && traversal.reached_edge_order.is_empty() {
        Some("no_edges_allowed_or_no_matching_path".to_string())
    } else {
        None
    }
}

fn push_limit_once(limits: &mut Vec<TraceLimit>, limit: TraceLimit) {
    if !limits.contains(&limit) {
        limits.push(limit);
    }
}

#[derive(Debug, Default)]
struct TraceExplanationIndex {
    cfg_links: HashMap<usize, CfgLinkInfo>,
    node_cfg_element: HashMap<usize, usize>,
    cfg_block_function: HashMap<usize, usize>,
    occurrence_ordinal_by_node: HashMap<usize, u64>,
    boundary_reason_by_node: HashMap<usize, String>,
    call_argument_index_by_edge: HashMap<usize, u32>,
    call_resolution_reason_by_edge: HashMap<usize, String>,
    flow_provenance_by_edge_id: HashMap<String, FlowProvenance>,
}

#[derive(Debug, Clone, Deserialize)]
struct FlowProvenance {
    edge_id: String,
    confidence: Option<String>,
    call_id: Option<String>,
    summary_id: Option<String>,
}

#[derive(Debug, Clone, Default)]
struct CfgLinkInfo {
    cfg_block_ordinal: Option<usize>,
    function_ordinal: Option<usize>,
    tu_id: Option<u64>,
    line: Option<u32>,
    column: Option<u32>,
}

#[derive(Debug, Clone, Default)]
struct NodeExplanation {
    cfg_element_ordinal: Option<usize>,
    cfg_block_ordinal: Option<usize>,
    function_ordinal: Option<usize>,
    tu_id: Option<u64>,
    line: Option<u32>,
    column: Option<u32>,
    boundary_reason: Option<String>,
}

impl TraceExplanationIndex {
    fn read(
        outputs: &TraceGraphOutputPaths,
        graph: &TraceCoreGraph,
        flow_edges_path: Option<&Path>,
        diagnostics: &mut Vec<TraceRunDiagnostic>,
    ) -> Self {
        let mut index = Self::from_core_edges(graph);
        index.load_cfg_links(&outputs.compact.cfg_link_table_bin, diagnostics);
        index.load_callsites(&outputs.compact.callsite_table_bin, diagnostics);
        index.load_occurrence_trace_index(&outputs.compact.occurrence_trace_index, diagnostics);
        index.load_boundary_index(&outputs.compact.boundary_index, diagnostics);
        index.load_call_arguments(&outputs.compact.call_argument_table_bin, graph, diagnostics);
        index.load_call_resolutions(
            &outputs.compact.call_resolution_table_bin,
            graph,
            diagnostics,
        );
        if let Some(path) = flow_edges_path {
            index.load_flow_provenance(path, diagnostics);
        }
        index
    }

    fn from_core_edges(graph: &TraceCoreGraph) -> Self {
        let mut index = Self::default();
        for node in graph.nodes.iter().flatten() {
            if node.kind == 3 {
                index.node_cfg_element.insert(node.ordinal, node.ordinal);
            }
        }
        for edge in graph.edges.iter().flatten() {
            match edge.kind {
                1 => {
                    index
                        .cfg_block_function
                        .insert(edge.to_ordinal, edge.from_ordinal);
                }
                3 | 6 => {
                    index
                        .node_cfg_element
                        .insert(edge.to_ordinal, edge.from_ordinal);
                }
                _ => {}
            }
        }
        index
    }

    fn load_cfg_links(&mut self, path: &Path, diagnostics: &mut Vec<TraceRunDiagnostic>) {
        match read_cfg_link_table(path) {
            Ok(rows) => {
                for row in rows {
                    let cfg_element_ordinal = row.cfg_element_ordinal as usize;
                    self.cfg_links.insert(
                        cfg_element_ordinal,
                        CfgLinkInfo {
                            cfg_block_ordinal: optional_ordinal(
                                row.cfg_block_ordinal,
                                row.flags,
                                TRACE_FLAG_HAS_CFG_BLOCK,
                            ),
                            function_ordinal: optional_ordinal(
                                row.function_ordinal,
                                row.flags,
                                TRACE_FLAG_HAS_FUNCTION,
                            ),
                            tu_id: optional_u64(row.tu_id_or_unknown, row.flags, TRACE_FLAG_HAS_TU),
                            line: flag_present(row.flags, TRACE_FLAG_HAS_SOURCE_SPAN)
                                .then_some(row.line),
                            column: flag_present(row.flags, TRACE_FLAG_HAS_SOURCE_SPAN)
                                .then_some(row.column),
                        },
                    );
                }
            }
            Err(error) => {
                push_explanation_degraded(diagnostics, "cfg_link_table_unavailable", error)
            }
        }
    }

    fn load_callsites(&mut self, path: &Path, diagnostics: &mut Vec<TraceRunDiagnostic>) {
        match read_callsite_table(path) {
            Ok(rows) => {
                for row in rows {
                    let callsite_ordinal = row.callsite_ordinal as usize;
                    if let Some(cfg_element_ordinal) = optional_ordinal(
                        row.cfg_element_ordinal,
                        row.flags,
                        TRACE_FLAG_HAS_CFG_ELEMENT,
                    ) {
                        self.node_cfg_element
                            .insert(callsite_ordinal, cfg_element_ordinal);
                    }
                }
            }
            Err(error) => {
                push_explanation_degraded(diagnostics, "callsite_table_unavailable", error)
            }
        }
    }

    fn load_occurrence_trace_index(
        &mut self,
        path: &Path,
        diagnostics: &mut Vec<TraceRunDiagnostic>,
    ) {
        match read_jsonl_typed::<OccurrenceTraceIndexRow>(path) {
            Ok(rows) => {
                for row in rows {
                    self.occurrence_ordinal_by_node
                        .insert(row.node_ordinal, row.occurrence_ordinal);
                }
            }
            Err(error) => {
                push_explanation_degraded(diagnostics, "occurrence_trace_index_unavailable", error)
            }
        }
    }

    fn load_boundary_index(&mut self, path: &Path, diagnostics: &mut Vec<TraceRunDiagnostic>) {
        match read_jsonl_typed::<BoundaryIndexRow>(path) {
            Ok(rows) => {
                for row in rows {
                    self.boundary_reason_by_node
                        .insert(row.node_ordinal, row.reason);
                }
            }
            Err(error) => {
                push_explanation_degraded(diagnostics, "boundary_index_unavailable", error)
            }
        }
    }

    fn load_call_arguments(
        &mut self,
        path: &Path,
        graph: &TraceCoreGraph,
        diagnostics: &mut Vec<TraceRunDiagnostic>,
    ) {
        match read_call_argument_table(path) {
            Ok(rows) => {
                let argument_edges = graph
                    .edges
                    .iter()
                    .flatten()
                    .filter(|edge| edge.kind == 7)
                    .map(|edge| edge.edge_ordinal)
                    .collect::<Vec<_>>();
                if argument_edges.len() != rows.len() {
                    diagnostics.push(TraceRunDiagnostic::explanation_degraded(
                        "call_argument_table_count_mismatch",
                        format!(
                            "call argument table has {} rows but edge table has {} call_argument edges",
                            rows.len(),
                            argument_edges.len()
                        ),
                    ));
                    return;
                }
                for (edge_ordinal, row) in argument_edges.into_iter().zip(rows) {
                    self.call_argument_index_by_edge
                        .insert(edge_ordinal, row.arg_index);
                }
            }
            Err(error) => {
                push_explanation_degraded(diagnostics, "call_argument_table_unavailable", error)
            }
        }
    }

    fn load_call_resolutions(
        &mut self,
        path: &Path,
        graph: &TraceCoreGraph,
        diagnostics: &mut Vec<TraceRunDiagnostic>,
    ) {
        match read_call_resolution_table(path) {
            Ok(rows) => {
                let mut reason_by_endpoint = HashMap::<(usize, usize, u32), String>::new();
                for row in rows {
                    reason_by_endpoint.insert(
                        (
                            row.callsite_ordinal as usize,
                            row.target_ordinal as usize,
                            row.target_kind,
                        ),
                        call_resolution_reason_from_code(row.reason).to_string(),
                    );
                }
                for edge in graph.edges.iter().flatten() {
                    let target_kind = match edge.kind {
                        8 => TRACE_CALL_TARGET_FUNCTION,
                        9 => TRACE_CALL_TARGET_BOUNDARY,
                        _ => continue,
                    };
                    if let Some(reason) =
                        reason_by_endpoint.get(&(edge.from_ordinal, edge.to_ordinal, target_kind))
                    {
                        self.call_resolution_reason_by_edge
                            .insert(edge.edge_ordinal, reason.clone());
                    }
                }
            }
            Err(error) => {
                push_explanation_degraded(diagnostics, "call_resolution_table_unavailable", error)
            }
        }
    }

    fn load_flow_provenance(&mut self, path: &Path, diagnostics: &mut Vec<TraceRunDiagnostic>) {
        match read_jsonl_typed::<FlowProvenance>(path) {
            Ok(rows) => {
                self.flow_provenance_by_edge_id = rows
                    .into_iter()
                    .map(|row| (row.edge_id.clone(), row))
                    .collect();
            }
            Err(error) => {
                push_explanation_degraded(diagnostics, "flow_provenance_unavailable", error)
            }
        }
    }

    fn flow_provenance(&self, edge_id: Option<&str>) -> Option<&FlowProvenance> {
        self.flow_provenance_by_edge_id.get(edge_id?)
    }

    fn explain_node(&self, graph: &TraceCoreGraph, node_ordinal: usize) -> NodeExplanation {
        let mut explanation = NodeExplanation::default();
        let Some(node) = graph.node(node_ordinal) else {
            return explanation;
        };
        match node.kind {
            1 => explanation.function_ordinal = Some(node_ordinal),
            2 => {
                explanation.cfg_block_ordinal = Some(node_ordinal);
                explanation.function_ordinal = self.cfg_block_function.get(&node_ordinal).copied();
            }
            3 => {
                explanation.cfg_element_ordinal = Some(node_ordinal);
                self.apply_cfg_link(&mut explanation, node_ordinal);
            }
            4 | 5 => {
                if let Some(cfg_element_ordinal) = self.node_cfg_element.get(&node_ordinal).copied()
                {
                    explanation.cfg_element_ordinal = Some(cfg_element_ordinal);
                    self.apply_cfg_link(&mut explanation, cfg_element_ordinal);
                }
            }
            6 => {
                explanation.boundary_reason =
                    self.boundary_reason_by_node.get(&node_ordinal).cloned();
            }
            _ => {}
        }
        explanation
    }

    fn apply_cfg_link(&self, explanation: &mut NodeExplanation, cfg_element_ordinal: usize) {
        let Some(link) = self.cfg_links.get(&cfg_element_ordinal) else {
            return;
        };
        explanation.cfg_block_ordinal = link.cfg_block_ordinal;
        explanation.function_ordinal = link.function_ordinal;
        explanation.tu_id = link.tu_id;
        explanation.line = link.line;
        explanation.column = link.column;
    }

    fn call_argument_index(&self, edge_ordinal: usize) -> Option<u32> {
        self.call_argument_index_by_edge.get(&edge_ordinal).copied()
    }

    fn call_resolution_reason(&self, edge_ordinal: usize) -> Option<&str> {
        self.call_resolution_reason_by_edge
            .get(&edge_ordinal)
            .map(String::as_str)
    }

    fn boundary_reason(&self, node_ordinal: usize) -> Option<&str> {
        self.boundary_reason_by_node
            .get(&node_ordinal)
            .map(String::as_str)
    }
}

fn push_explanation_degraded(
    diagnostics: &mut Vec<TraceRunDiagnostic>,
    kind: &'static str,
    error: TraceRunError,
) {
    diagnostics.push(TraceRunDiagnostic::explanation_degraded(
        kind,
        error.to_string(),
    ));
}

fn flag_present(flags: u32, flag: u32) -> bool {
    flags & flag != 0
}

fn optional_ordinal(value: u64, flags: u32, flag: u32) -> Option<usize> {
    (flag_present(flags, flag) && value != TRACE_UNKNOWN_ORDINAL).then_some(value as usize)
}

fn optional_u64(value: u64, flags: u32, flag: u32) -> Option<u64> {
    (flag_present(flags, flag) && value != TRACE_UNKNOWN_ORDINAL).then_some(value)
}

fn write_trace_run_rows(
    outputs: &TraceRunOutputPaths,
    graph: &TraceCoreGraph,
    explanation: &TraceExplanationIndex,
    traversal: &TraversalResult,
    filters: &TraceRunFilters,
) -> Result<(), TraceRunError> {
    let output_node_codes = filters.output_node_codes();
    let output_edge_codes = filters.output_edge_codes();
    let reached_nodes = traversal
        .reached_order
        .iter()
        .filter(|ordinal| {
            output_node_codes
                .as_ref()
                .map(|allowed| {
                    graph
                        .node(**ordinal)
                        .is_some_and(|node| allowed.contains(&node.kind))
                })
                .unwrap_or(true)
        })
        .map(|ordinal| {
            let node = graph.nodes[*ordinal]
                .as_ref()
                .expect("reached node must exist");
            let state = traversal.reached[*ordinal]
                .as_ref()
                .expect("reached state must exist");
            let node_explanation = explanation.explain_node(graph, *ordinal);
            serde_json::json!({
                "ordinal": node.ordinal,
                "node_ordinal": node.ordinal,
                "kind": trace_node_kind_from_code(node.kind).unwrap_or("unknown"),
                "node_kind": trace_node_kind_from_code(node.kind).unwrap_or("unknown"),
                "kind_code": node.kind,
                "node_id": node.node_id,
                "canonical_node_id": node.node_id,
                "alias_node_id": graph.node_alias(node.ordinal),
                "primary_id": node.primary_id,
                "depth": state.depth,
                "predecessor_node_ordinal": state.predecessor_node,
                "predecessor_edge_ordinal": state.predecessor_edge,
                "cfg_element_ordinal": node_explanation.cfg_element_ordinal,
                "cfg_element_node_id": node_explanation
                    .cfg_element_ordinal
                    .and_then(|ordinal| graph.node(ordinal))
                    .map(|node| node.node_id.as_str()),
                "cfg_block_ordinal": node_explanation.cfg_block_ordinal,
                "function_ordinal": node_explanation.function_ordinal,
                "tu_id": node_explanation.tu_id,
                "tu": node_explanation.tu_id.map(|tu_id| format!("tu:{tu_id}")),
                "line": node_explanation.line,
                "column": node_explanation.column,
                "boundary_reason": node_explanation.boundary_reason,
            })
        })
        .collect::<Vec<_>>();
    write_jsonl(&outputs.reached_nodes, &reached_nodes)?;

    let reached_edges = traversal
        .reached_edge_order
        .iter()
        .filter(|edge_ordinal| {
            output_edge_codes
                .as_ref()
                .map(|allowed| {
                    graph.edges[**edge_ordinal]
                        .as_ref()
                        .is_some_and(|edge| allowed.contains(&edge.kind))
                })
                .unwrap_or(true)
        })
        .map(|edge_ordinal| {
            let edge = graph.edges[*edge_ordinal]
                .as_ref()
                .expect("reached edge must exist");
            edge_json(graph, explanation, edge)
        })
        .collect::<Vec<_>>();
    write_jsonl(&outputs.reached_edges, &reached_edges)?;

    let paths = traversal
        .reached_order
        .iter()
        .map(|ordinal| {
            let state = traversal.reached[*ordinal]
                .as_ref()
                .expect("reached state must exist");
            let (node_ordinals, edge_ordinals) = reconstruct_path(*ordinal, traversal);
            let target_node = graph.node(*ordinal).expect("target node must exist");
            serde_json::json!({
                "target_ordinal": ordinal,
                "target_node_ordinal": ordinal,
                "target_node_id": target_node.node_id,
                "target_alias_node_id": graph.node_alias(*ordinal),
                "target_node_kind": trace_node_kind_from_code(target_node.kind).unwrap_or("unknown"),
                "depth": state.depth,
                "path_mode": TRACE_PATH_MODE,
                "node_ordinals": node_ordinals,
                "edge_ordinals": edge_ordinals,
                "steps": path_steps(graph, explanation, &node_ordinals, &edge_ordinals),
            })
        })
        .collect::<Vec<_>>();
    write_jsonl(&outputs.paths, &paths)
}

fn node_step_json(graph: &TraceCoreGraph, node_ordinal: usize) -> Value {
    let node = graph.node(node_ordinal).expect("path node must exist");
    serde_json::json!({
        "step_kind": "node",
        "node_ordinal": node.ordinal,
        "node_id": node.node_id,
        "canonical_node_id": node.node_id,
        "alias_node_id": graph.node_alias(node.ordinal),
        "node_kind": trace_node_kind_from_code(node.kind).unwrap_or("unknown"),
    })
}

fn edge_json(
    graph: &TraceCoreGraph,
    explanation: &TraceExplanationIndex,
    edge: &TraceEdgeRow,
) -> Value {
    let from_node = graph
        .node(edge.from_ordinal)
        .expect("edge from node must exist");
    let to_node = graph
        .node(edge.to_ordinal)
        .expect("edge to node must exist");
    let boundary_reason = if edge.kind == 9 {
        explanation
            .boundary_reason(edge.to_ordinal)
            .map(str::to_string)
            .or_else(|| {
                explanation
                    .boundary_reason(edge.from_ordinal)
                    .map(str::to_string)
            })
    } else {
        None
    };
    let flow_provenance = explanation.flow_provenance(edge.payload_ref.as_deref());
    serde_json::json!({
        "edge_ordinal": edge.edge_ordinal,
        "kind": trace_edge_kind_from_code(edge.kind).unwrap_or("unknown"),
        "edge_kind": trace_edge_kind_from_code(edge.kind).unwrap_or("unknown"),
        "kind_code": edge.kind,
        "from_ordinal": edge.from_ordinal,
        "to_ordinal": edge.to_ordinal,
        "from_node_ordinal": edge.from_ordinal,
        "to_node_ordinal": edge.to_ordinal,
        "from_node_id": from_node.node_id,
        "to_node_id": to_node.node_id,
        "from_alias_node_id": graph.node_alias(edge.from_ordinal),
        "to_alias_node_id": graph.node_alias(edge.to_ordinal),
        "from_node_kind": trace_node_kind_from_code(from_node.kind).unwrap_or("unknown"),
        "to_node_kind": trace_node_kind_from_code(to_node.kind).unwrap_or("unknown"),
        "argument_index": explanation.call_argument_index(edge.edge_ordinal),
        "resolution_reason": explanation.call_resolution_reason(edge.edge_ordinal),
        "boundary_reason": boundary_reason,
        "payload_ref": edge.payload_ref,
        "confidence": flow_provenance.and_then(|value| value.confidence.as_deref()),
        "call_id": flow_provenance.and_then(|value| value.call_id.as_deref()),
        "summary_id": flow_provenance.and_then(|value| value.summary_id.as_deref()),
    })
}

fn edge_step_json(
    graph: &TraceCoreGraph,
    explanation: &TraceExplanationIndex,
    edge_ordinal: usize,
) -> Value {
    let edge = graph.edges[edge_ordinal]
        .as_ref()
        .expect("path edge must exist");
    let mut value = edge_json(graph, explanation, edge);
    if let Some(object) = value.as_object_mut() {
        object.insert("step_kind".to_string(), Value::String("edge".to_string()));
    }
    value
}

fn path_steps(
    graph: &TraceCoreGraph,
    explanation: &TraceExplanationIndex,
    node_ordinals: &[usize],
    edge_ordinals: &[usize],
) -> Vec<Value> {
    let mut steps = Vec::with_capacity(node_ordinals.len() + edge_ordinals.len());
    for (index, node_ordinal) in node_ordinals.iter().enumerate() {
        if index > 0 {
            steps.push(edge_step_json(graph, explanation, edge_ordinals[index - 1]));
        }
        steps.push(node_step_json(graph, *node_ordinal));
    }
    steps
}

fn reconstruct_path(target: usize, traversal: &TraversalResult) -> (Vec<usize>, Vec<usize>) {
    let mut nodes = Vec::new();
    let mut edges = Vec::new();
    let mut current = target;
    loop {
        nodes.push(current);
        let Some(state) = traversal.reached[current].as_ref() else {
            break;
        };
        match (state.predecessor_node, state.predecessor_edge) {
            (Some(prev), Some(edge)) => {
                edges.push(edge);
                current = prev;
            }
            _ => break,
        }
    }
    nodes.reverse();
    edges.reverse();
    (nodes, edges)
}

fn read_node_table(path: &Path) -> Result<Vec<Option<TraceNodeRow>>, TraceRunError> {
    let bytes = fs::read(path).map_err(|source| TraceRunError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let header = read_binary_header(
        path,
        &bytes,
        TRACE_NODE_RECORD_KIND,
        TRACE_BINARY_VARIABLE_RECORD_SIZE,
        trace_binary_schema_hash(TRACE_NODE_TABLE_SCHEMA),
    )?;
    let mut offset = TRACE_BINARY_HEADER_LEN;
    let mut rows = vec![None; header.record_count];
    for _ in 0..header.record_count {
        let ordinal = read_u64_from_bytes(path, &bytes, &mut offset)? as usize;
        let kind = read_u8_from_bytes(path, &bytes, &mut offset)?;
        let node_id = read_str_from_bytes(path, &bytes, &mut offset)?;
        let primary_id = read_optional_str_from_bytes(path, &bytes, &mut offset)?;
        if ordinal >= rows.len() {
            return Err(TraceRunError::InvalidArtifact(format!(
                "node ordinal {ordinal} is out of range at {}",
                path.display()
            )));
        }
        if rows[ordinal].is_some() {
            return Err(TraceRunError::InvalidArtifact(format!(
                "duplicate node ordinal {ordinal} at {}",
                path.display()
            )));
        }
        rows[ordinal] = Some(TraceNodeRow {
            ordinal,
            kind,
            node_id,
            primary_id,
        });
    }
    ensure_no_trailing_bytes(path, bytes.len(), offset)?;
    if let Some((missing, _)) = rows.iter().enumerate().find(|(_, row)| row.is_none()) {
        return Err(TraceRunError::InvalidArtifact(format!(
            "missing node ordinal {missing} at {}",
            path.display()
        )));
    }
    Ok(rows)
}

fn read_edge_table(path: &Path) -> Result<Vec<Option<TraceEdgeRow>>, TraceRunError> {
    let bytes = fs::read(path).map_err(|source| TraceRunError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let header = read_binary_header(
        path,
        &bytes,
        TRACE_EDGE_RECORD_KIND,
        TRACE_BINARY_VARIABLE_RECORD_SIZE,
        trace_binary_schema_hash(TRACE_EDGE_TABLE_SCHEMA),
    )?;
    let mut offset = TRACE_BINARY_HEADER_LEN;
    let mut rows = vec![None; header.record_count];
    for _ in 0..header.record_count {
        let edge_ordinal = read_u64_from_bytes(path, &bytes, &mut offset)? as usize;
        let from_ordinal = read_u64_from_bytes(path, &bytes, &mut offset)? as usize;
        let to_ordinal = read_u64_from_bytes(path, &bytes, &mut offset)? as usize;
        let kind = read_u8_from_bytes(path, &bytes, &mut offset)?;
        let payload_ref = read_optional_str_from_bytes(path, &bytes, &mut offset)?;
        if edge_ordinal >= rows.len() {
            return Err(TraceRunError::InvalidArtifact(format!(
                "edge ordinal {edge_ordinal} is out of range at {}",
                path.display()
            )));
        }
        if rows[edge_ordinal].is_some() {
            return Err(TraceRunError::InvalidArtifact(format!(
                "duplicate edge ordinal {edge_ordinal} at {}",
                path.display()
            )));
        }
        rows[edge_ordinal] = Some(TraceEdgeRow {
            edge_ordinal,
            from_ordinal,
            to_ordinal,
            kind,
            payload_ref,
        });
    }
    ensure_no_trailing_bytes(path, bytes.len(), offset)?;
    if let Some((missing, _)) = rows.iter().enumerate().find(|(_, row)| row.is_none()) {
        return Err(TraceRunError::InvalidArtifact(format!(
            "missing edge ordinal {missing} at {}",
            path.display()
        )));
    }
    Ok(rows)
}

fn read_cfg_link_table(path: &Path) -> Result<Vec<CfgLinkRow>, TraceRunError> {
    let bytes = fs::read(path).map_err(|source| TraceRunError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let header = read_binary_header(
        path,
        &bytes,
        TRACE_CFG_LINK_RECORD_KIND,
        TRACE_CFG_LINK_RECORD_SIZE,
        trace_binary_schema_hash(TRACE_CFG_LINK_TABLE_SCHEMA),
    )?;
    let mut offset = TRACE_BINARY_HEADER_LEN;
    let mut rows = Vec::with_capacity(header.record_count);
    for _ in 0..header.record_count {
        rows.push(CfgLinkRow {
            cfg_element_ordinal: read_u64_from_bytes(path, &bytes, &mut offset)?,
            cfg_block_ordinal: read_u64_from_bytes(path, &bytes, &mut offset)?,
            function_ordinal: read_u64_from_bytes(path, &bytes, &mut offset)?,
            tu_id_or_unknown: read_u64_from_bytes(path, &bytes, &mut offset)?,
            _source_file_hash_ordinal: read_u64_from_bytes(path, &bytes, &mut offset)?,
            line: read_u32_from_bytes(path, &bytes, &mut offset)?,
            column: read_u32_from_bytes(path, &bytes, &mut offset)?,
            flags: read_u32_from_bytes(path, &bytes, &mut offset)?,
        });
    }
    ensure_no_trailing_bytes(path, bytes.len(), offset)?;
    Ok(rows)
}

fn read_callsite_table(path: &Path) -> Result<Vec<CallsiteRow>, TraceRunError> {
    let bytes = fs::read(path).map_err(|source| TraceRunError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let header = read_binary_header(
        path,
        &bytes,
        TRACE_CALLSITE_RECORD_KIND,
        TRACE_CALLSITE_RECORD_SIZE,
        trace_binary_schema_hash(TRACE_CALLSITE_TABLE_SCHEMA),
    )?;
    let mut offset = TRACE_BINARY_HEADER_LEN;
    let mut rows = Vec::with_capacity(header.record_count);
    for _ in 0..header.record_count {
        rows.push(CallsiteRow {
            callsite_ordinal: read_u64_from_bytes(path, &bytes, &mut offset)?,
            cfg_element_ordinal: read_u64_from_bytes(path, &bytes, &mut offset)?,
            _function_ordinal: read_u64_from_bytes(path, &bytes, &mut offset)?,
            _tu_id_or_unknown: read_u64_from_bytes(path, &bytes, &mut offset)?,
            _arg_start: read_u64_from_bytes(path, &bytes, &mut offset)?,
            _arg_count: read_u32_from_bytes(path, &bytes, &mut offset)?,
            _resolution_start: read_u64_from_bytes(path, &bytes, &mut offset)?,
            _resolution_count: read_u32_from_bytes(path, &bytes, &mut offset)?,
            flags: read_u32_from_bytes(path, &bytes, &mut offset)?,
        });
    }
    ensure_no_trailing_bytes(path, bytes.len(), offset)?;
    Ok(rows)
}

fn read_call_argument_table(path: &Path) -> Result<Vec<CallArgumentRow>, TraceRunError> {
    let bytes = fs::read(path).map_err(|source| TraceRunError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let header = read_binary_header(
        path,
        &bytes,
        TRACE_CALL_ARGUMENT_RECORD_KIND,
        TRACE_CALL_ARGUMENT_RECORD_SIZE,
        trace_binary_schema_hash(TRACE_CALL_ARGUMENT_TABLE_SCHEMA),
    )?;
    let mut offset = TRACE_BINARY_HEADER_LEN;
    let mut rows = Vec::with_capacity(header.record_count);
    for _ in 0..header.record_count {
        rows.push(CallArgumentRow {
            _callsite_ordinal: read_u64_from_bytes(path, &bytes, &mut offset)?,
            arg_index: read_u32_from_bytes(path, &bytes, &mut offset)?,
            _occurrence_ordinal: read_u64_from_bytes(path, &bytes, &mut offset)?,
            _flags: read_u32_from_bytes(path, &bytes, &mut offset)?,
        });
    }
    ensure_no_trailing_bytes(path, bytes.len(), offset)?;
    Ok(rows)
}

fn read_call_resolution_table(path: &Path) -> Result<Vec<CallResolutionRow>, TraceRunError> {
    let bytes = fs::read(path).map_err(|source| TraceRunError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let header = read_binary_header(
        path,
        &bytes,
        TRACE_CALL_RESOLUTION_RECORD_KIND,
        TRACE_CALL_RESOLUTION_RECORD_SIZE,
        trace_binary_schema_hash(TRACE_CALL_RESOLUTION_TABLE_SCHEMA),
    )?;
    let mut offset = TRACE_BINARY_HEADER_LEN;
    let mut rows = Vec::with_capacity(header.record_count);
    for _ in 0..header.record_count {
        rows.push(CallResolutionRow {
            callsite_ordinal: read_u64_from_bytes(path, &bytes, &mut offset)?,
            target_kind: read_u32_from_bytes(path, &bytes, &mut offset)?,
            target_ordinal: read_u64_from_bytes(path, &bytes, &mut offset)?,
            reason: read_u32_from_bytes(path, &bytes, &mut offset)?,
            _flags: read_u32_from_bytes(path, &bytes, &mut offset)?,
        });
    }
    ensure_no_trailing_bytes(path, bytes.len(), offset)?;
    Ok(rows)
}

fn read_jsonl_typed<T>(path: &Path) -> Result<Vec<T>, TraceRunError>
where
    T: for<'de> Deserialize<'de>,
{
    let contents = fs::read_to_string(path).map_err(|source| TraceRunError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    contents
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).map_err(TraceRunError::JsonValue))
        .collect()
}

#[derive(Debug, Clone)]
struct TraceBinaryHeader {
    record_count: usize,
}

fn read_binary_header(
    path: &Path,
    bytes: &[u8],
    expected_record_kind: u32,
    expected_record_size: u32,
    expected_schema_hash: [u8; 32],
) -> Result<TraceBinaryHeader, TraceRunError> {
    if bytes.len() < TRACE_BINARY_HEADER_LEN || &bytes[..4] != TRACE_BINARY_MAGIC {
        return Err(TraceRunError::InvalidArtifact(format!(
            "bad trace binary table magic at {}",
            path.display()
        )));
    }
    let mut offset = 4;
    let format_version = read_u32_from_bytes(path, bytes, &mut offset)?;
    let record_kind = read_u32_from_bytes(path, bytes, &mut offset)?;
    let record_size = read_u32_from_bytes(path, bytes, &mut offset)?;
    let record_count = read_u64_from_bytes(path, bytes, &mut offset)? as usize;
    let endianness = read_u32_from_bytes(path, bytes, &mut offset)?;
    let schema_hash = read_32_bytes(path, bytes, &mut offset)?;
    let payload_sha256 = read_32_bytes(path, bytes, &mut offset)?;
    if format_version != TRACE_BINARY_FORMAT_VERSION {
        return Err(TraceRunError::InvalidArtifact(format!(
            "unsupported trace binary table version {} at {}",
            format_version,
            path.display()
        )));
    }
    if record_kind != expected_record_kind {
        return Err(TraceRunError::InvalidArtifact(format!(
            "unexpected trace binary table record kind {} at {}",
            record_kind,
            path.display()
        )));
    }
    if record_size != expected_record_size {
        return Err(TraceRunError::InvalidArtifact(format!(
            "unexpected trace binary table record size {} at {}",
            record_size,
            path.display()
        )));
    }
    if endianness != TRACE_BINARY_ENDIAN_LITTLE {
        return Err(TraceRunError::InvalidArtifact(format!(
            "unsupported trace binary table endianness {} at {}",
            endianness,
            path.display()
        )));
    }
    if schema_hash != expected_schema_hash {
        return Err(TraceRunError::InvalidArtifact(format!(
            "trace binary table schema hash mismatch at {}",
            path.display()
        )));
    }
    let actual_payload = Sha256::digest(&bytes[TRACE_BINARY_HEADER_LEN..]);
    if payload_sha256.as_slice() != actual_payload.as_slice() {
        return Err(TraceRunError::InvalidArtifact(format!(
            "trace binary table payload hash mismatch at {}",
            path.display()
        )));
    }
    Ok(TraceBinaryHeader { record_count })
}

fn read_u8_from_bytes(path: &Path, bytes: &[u8], offset: &mut usize) -> Result<u8, TraceRunError> {
    if *offset >= bytes.len() {
        return Err(truncated_trace_table(path));
    }
    let value = bytes[*offset];
    *offset += 1;
    Ok(value)
}

fn read_u32_from_bytes(
    path: &Path,
    bytes: &[u8],
    offset: &mut usize,
) -> Result<u32, TraceRunError> {
    if *offset + 4 > bytes.len() {
        return Err(truncated_trace_table(path));
    }
    let mut value = [0_u8; 4];
    value.copy_from_slice(&bytes[*offset..*offset + 4]);
    *offset += 4;
    Ok(u32::from_le_bytes(value))
}

fn read_u64_from_bytes(
    path: &Path,
    bytes: &[u8],
    offset: &mut usize,
) -> Result<u64, TraceRunError> {
    if *offset + 8 > bytes.len() {
        return Err(truncated_trace_table(path));
    }
    let mut value = [0_u8; 8];
    value.copy_from_slice(&bytes[*offset..*offset + 8]);
    *offset += 8;
    Ok(u64::from_le_bytes(value))
}

fn read_32_bytes(path: &Path, bytes: &[u8], offset: &mut usize) -> Result<[u8; 32], TraceRunError> {
    if *offset + 32 > bytes.len() {
        return Err(truncated_trace_table(path));
    }
    let mut value = [0_u8; 32];
    value.copy_from_slice(&bytes[*offset..*offset + 32]);
    *offset += 32;
    Ok(value)
}

fn read_str_from_bytes(
    path: &Path,
    bytes: &[u8],
    offset: &mut usize,
) -> Result<String, TraceRunError> {
    let len = read_u32_from_bytes(path, bytes, offset)? as usize;
    if *offset + len > bytes.len() {
        return Err(truncated_trace_table(path));
    }
    let value = std::str::from_utf8(&bytes[*offset..*offset + len])
        .map_err(|source| {
            TraceRunError::InvalidArtifact(format!(
                "invalid UTF-8 string in trace table at {}: {}",
                path.display(),
                source
            ))
        })?
        .to_string();
    *offset += len;
    Ok(value)
}

fn read_optional_str_from_bytes(
    path: &Path,
    bytes: &[u8],
    offset: &mut usize,
) -> Result<Option<String>, TraceRunError> {
    match read_u8_from_bytes(path, bytes, offset)? {
        0 => Ok(None),
        1 => read_str_from_bytes(path, bytes, offset).map(Some),
        _ => Err(TraceRunError::InvalidArtifact(format!(
            "bad optional string tag in trace binary table at {}",
            path.display()
        ))),
    }
}

fn ensure_no_trailing_bytes(path: &Path, len: usize, offset: usize) -> Result<(), TraceRunError> {
    if offset != len {
        return Err(TraceRunError::InvalidArtifact(format!(
            "trace binary table has trailing bytes at {}",
            path.display()
        )));
    }
    Ok(())
}

fn truncated_trace_table(path: &Path) -> TraceRunError {
    TraceRunError::InvalidArtifact(format!(
        "truncated trace binary table at {}",
        path.display()
    ))
}

fn trace_binary_schema_hash(schema: &str) -> [u8; 32] {
    let digest = Sha256::digest(schema.as_bytes());
    let mut bytes = [0_u8; 32];
    bytes.copy_from_slice(&digest);
    bytes
}

fn trace_node_kind_from_code(code: u8) -> Option<&'static str> {
    match code {
        1 => Some("function"),
        2 => Some("cfg_block"),
        3 => Some("cfg_element"),
        4 => Some("occurrence"),
        5 => Some("callsite"),
        6 => Some("callee_boundary"),
        _ => None,
    }
}

fn trace_node_code_from_kind(kind: &str) -> Option<u8> {
    match kind {
        "function" => Some(1),
        "cfg_block" => Some(2),
        "cfg_element" => Some(3),
        "occurrence" => Some(4),
        "callsite" => Some(5),
        "callee_boundary" => Some(6),
        _ => None,
    }
}

fn trace_edge_kind_from_code(code: u8) -> Option<&'static str> {
    match code {
        1 => Some("function_contains_cfg_block"),
        2 => Some("cfg_block_contains_cfg_element"),
        3 => Some("cfg_element_contains_occurrence"),
        4 => Some("cfg_successor"),
        5 => Some("flow"),
        6 => Some("callsite_at_cfg_element"),
        7 => Some("call_argument"),
        8 => Some("call_resolves_to_function"),
        9 => Some("call_resolves_to_boundary"),
        10 => Some("def_use"),
        _ => None,
    }
}

fn trace_edge_code_from_kind(kind: &str) -> Option<u8> {
    match kind {
        "function_contains_cfg_block" => Some(1),
        "cfg_block_contains_cfg_element" => Some(2),
        "cfg_element_contains_occurrence" => Some(3),
        "cfg_successor" => Some(4),
        "flow" => Some(5),
        "callsite_at_cfg_element" => Some(6),
        "call_argument" => Some(7),
        "call_resolves_to_function" => Some(8),
        "call_resolves_to_boundary" => Some(9),
        "def_use" => Some(10),
        _ => None,
    }
}

fn call_resolution_reason_from_code(code: u32) -> &'static str {
    match code {
        TRACE_CALL_REASON_DIRECT => "direct",
        TRACE_CALL_REASON_MISSING_CALLEE_USR => "missing_callee_usr",
        TRACE_CALL_REASON_EXTERNAL_OR_UNINDEXED => "external_or_unindexed",
        TRACE_CALL_REASON_BUILTIN_OR_INTRINSIC => "builtin_or_intrinsic",
        TRACE_CALL_REASON_STDLIB_OR_TEMPLATE_LIKE => "stdlib_or_template_like",
        _ => "unknown",
    }
}

fn read_json<T>(path: &Path) -> Result<T, TraceRunError>
where
    T: for<'de> Deserialize<'de>,
{
    let contents = fs::read_to_string(path).map_err(|source| TraceRunError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    serde_json::from_str(&contents).map_err(|source| TraceRunError::Json {
        path: path.to_path_buf(),
        source,
    })
}

fn write_json_pretty<T: Serialize>(path: &Path, value: &T) -> Result<(), TraceRunError> {
    let json = serde_json::to_string_pretty(value).map_err(TraceRunError::JsonValue)?;
    fs::write(path, json).map_err(|source| TraceRunError::Io {
        path: path.to_path_buf(),
        source,
    })
}

fn write_jsonl(path: &Path, values: &[Value]) -> Result<(), TraceRunError> {
    let file = fs::File::create(path).map_err(|source| TraceRunError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut file = BufWriter::with_capacity(TRACE_RUN_BUF_CAPACITY, file);
    for value in values {
        let mut line = serde_json::to_vec(value).map_err(TraceRunError::JsonValue)?;
        line.push(b'\n');
        file.write_all(&line).map_err(|source| TraceRunError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    }
    file.flush().map_err(|source| TraceRunError::Io {
        path: path.to_path_buf(),
        source,
    })
}

fn write_diagnostics(path: &Path, diagnostics: &[TraceRunDiagnostic]) -> Result<(), TraceRunError> {
    let values = diagnostics
        .iter()
        .map(|diagnostic| serde_json::to_value(diagnostic).map_err(TraceRunError::JsonValue))
        .collect::<Result<Vec<_>, _>>()?;
    write_jsonl(path, &values)
}

fn write_empty_jsonl(path: &Path) -> Result<(), TraceRunError> {
    fs::write(path, "").map_err(|source| TraceRunError::Io {
        path: path.to_path_buf(),
        source,
    })
}

fn file_sha256(path: &Path) -> Result<String, TraceRunError> {
    let bytes = fs::read(path).map_err(|source| TraceRunError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(format!("{:x}", Sha256::digest(&bytes)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trace_graph::{
        TraceCompactManifest, TraceGraphIntegritySummary, TraceGraphPhaseTiming,
    };
    use std::collections::BTreeMap;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn def_use_edge_kind_round_trips() {
        assert_eq!(trace_edge_code_from_kind("def_use"), Some(10));
        assert_eq!(trace_edge_kind_from_code(10), Some("def_use"));
    }

    #[test]
    fn trace_runner_forward_reaches_flow_target() {
        let fixture = trace_fixture("trace-runner-forward", FixtureEdit::None);

        let output = run_trace(&TraceRunRequest {
            trace_graph_manifest: fixture.manifest,
            out_dir: fixture.root.join("run"),
            start: TraceStart::NodeOrdinal(3),
            direction: TraceDirection::Forward,
            limits: TraceRunLimits {
                max_depth: 2,
                ..TraceRunLimits::default()
            },
            filters: TraceRunFilters::default(),
        })
        .unwrap();

        assert_eq!(output.manifest.status, TraceRunStatus::Succeeded);
        let reached = read_jsonl_values(&output.outputs.reached_nodes);
        assert!(reached
            .iter()
            .any(|row| row["ordinal"] == 4 && row["depth"] == 1));
        let paths = read_jsonl_values(&output.outputs.paths);
        let target = paths.iter().find(|row| row["target_ordinal"] == 4).unwrap();
        assert_eq!(target["node_ordinals"], serde_json::json!([3, 4]));
        assert_eq!(target["edge_ordinals"], serde_json::json!([4]));
        let reached_edges = read_jsonl_values(&output.outputs.reached_edges);
        let flow_edge = reached_edges
            .iter()
            .find(|row| row["edge_ordinal"] == 4)
            .unwrap();
        assert_eq!(flow_edge["confidence"], "interprocedural_summary");
        assert_eq!(flow_edge["call_id"], "call:0");
        assert_eq!(flow_edge["summary_id"], "summary:0");
    }

    #[test]
    fn trace_runner_from_node_id_matches_from_ordinal() {
        let fixture = trace_fixture("trace-runner-node-id-equivalence", FixtureEdit::None);

        let by_ordinal = run_trace(&TraceRunRequest {
            trace_graph_manifest: fixture.manifest.clone(),
            out_dir: fixture.root.join("ordinal-run"),
            start: TraceStart::NodeOrdinal(3),
            direction: TraceDirection::Forward,
            limits: TraceRunLimits {
                max_depth: 2,
                ..TraceRunLimits::default()
            },
            filters: TraceRunFilters::default(),
        })
        .unwrap();
        let by_node_id = run_trace(&TraceRunRequest {
            trace_graph_manifest: fixture.manifest,
            out_dir: fixture.root.join("node-id-run"),
            start: TraceStart::NodeId("occurrence:0".to_string()),
            direction: TraceDirection::Forward,
            limits: TraceRunLimits {
                max_depth: 2,
                ..TraceRunLimits::default()
            },
            filters: TraceRunFilters::default(),
        })
        .unwrap();

        assert_eq!(by_node_id.manifest.start_ordinal, Some(3));
        assert_eq!(
            by_node_id.manifest.start_node_id.as_deref(),
            Some("occurrence:0")
        );
        assert_eq!(
            by_node_id.manifest.reached_node_count,
            by_ordinal.manifest.reached_node_count
        );
        assert_eq!(
            by_node_id.manifest.reached_edge_count,
            by_ordinal.manifest.reached_edge_count
        );
        assert_eq!(
            read_jsonl_values(&by_node_id.outputs.paths),
            read_jsonl_values(&by_ordinal.outputs.paths)
        );
    }

    #[test]
    fn trace_runner_from_node_id_starts_supported_node_kinds() {
        let fixture = trace_fixture("trace-runner-node-id-kinds", FixtureEdit::None);
        for (node_id, expected_resolved, run_dir) in [
            ("callsite:0", "callsite:call:0", "callsite-run"),
            (
                "cfg_element:0",
                "cfg_element:cfg_element:0",
                "cfg-element-run",
            ),
            (
                "callee_boundary:0",
                "callee_boundary:boundary:0",
                "boundary-run",
            ),
        ] {
            let output = run_trace(&TraceRunRequest {
                trace_graph_manifest: fixture.manifest.clone(),
                out_dir: fixture.root.join(run_dir),
                start: TraceStart::NodeId(node_id.to_string()),
                direction: TraceDirection::Forward,
                limits: TraceRunLimits {
                    max_depth: 1,
                    ..TraceRunLimits::default()
                },
                filters: TraceRunFilters::default(),
            })
            .unwrap();

            assert!(matches!(
                output.manifest.status,
                TraceRunStatus::Succeeded | TraceRunStatus::SucceededWithLimit
            ));
            assert_eq!(output.manifest.structural_diagnostic_count, 0);
            assert_eq!(output.manifest.user_diagnostic_count, 0);
            assert_eq!(
                output.manifest.start_node_id.as_deref(),
                Some(expected_resolved)
            );
        }
    }

    #[test]
    fn trace_run_manifest_records_start_resolution_for_ordinal_and_alias() {
        let fixture = trace_fixture("trace-runner-start-resolution", FixtureEdit::None);

        let ordinal_output = run_trace(&TraceRunRequest {
            trace_graph_manifest: fixture.manifest.clone(),
            out_dir: fixture.root.join("ordinal-run"),
            start: TraceStart::NodeOrdinal(5),
            direction: TraceDirection::Forward,
            limits: TraceRunLimits::default(),
            filters: TraceRunFilters::default(),
        })
        .unwrap();
        assert_eq!(ordinal_output.manifest.start.input_kind, "ordinal");
        assert_eq!(ordinal_output.manifest.start.input_value, "5");
        assert_eq!(ordinal_output.manifest.start.resolved_node_ordinal, Some(5));
        assert_eq!(
            ordinal_output.manifest.start.resolved_node_id.as_deref(),
            Some("callsite:call:0")
        );
        assert_eq!(
            ordinal_output
                .manifest
                .start
                .resolved_alias_node_id
                .as_deref(),
            Some("callsite:0")
        );

        let alias_output = run_trace(&TraceRunRequest {
            trace_graph_manifest: fixture.manifest,
            out_dir: fixture.root.join("alias-run"),
            start: TraceStart::NodeId("callsite:0".to_string()),
            direction: TraceDirection::Forward,
            limits: TraceRunLimits::default(),
            filters: TraceRunFilters::default(),
        })
        .unwrap();
        assert_eq!(alias_output.manifest.start.input_kind, "node_id");
        assert_eq!(alias_output.manifest.start.input_value, "callsite:0");
        assert_eq!(alias_output.manifest.start.resolved_node_ordinal, Some(5));
        assert_eq!(
            alias_output.manifest.start.resolved_node_id.as_deref(),
            Some("callsite:call:0")
        );
    }

    #[test]
    fn trace_runner_writes_readable_node_edge_and_path_explanations() {
        let fixture = trace_fixture("trace-runner-readable-output", FixtureEdit::None);

        let output = run_trace(&TraceRunRequest {
            trace_graph_manifest: fixture.manifest,
            out_dir: fixture.root.join("run"),
            start: TraceStart::NodeId("callsite:0".to_string()),
            direction: TraceDirection::Forward,
            limits: TraceRunLimits {
                max_depth: 1,
                ..TraceRunLimits::default()
            },
            filters: TraceRunFilters::default(),
        })
        .unwrap();

        let reached_nodes = read_jsonl_values(&output.outputs.reached_nodes);
        let callsite = reached_nodes
            .iter()
            .find(|row| row["node_ordinal"] == 5)
            .unwrap();
        assert_eq!(callsite["canonical_node_id"], "callsite:call:0");
        assert_eq!(callsite["alias_node_id"], "callsite:0");
        assert_eq!(callsite["node_kind"], "callsite");
        assert_eq!(callsite["cfg_element_ordinal"], 2);
        assert_eq!(callsite["cfg_element_node_id"], "cfg_element:cfg_element:0");
        assert_eq!(callsite["cfg_block_ordinal"], 1);
        assert_eq!(callsite["function_ordinal"], 0);
        assert_eq!(callsite["tu_id"], 10);
        assert_eq!(callsite["tu"], "tu:10");
        assert_eq!(callsite["line"], 11);
        assert_eq!(callsite["column"], 12);

        let boundary = reached_nodes
            .iter()
            .find(|row| row["node_ordinal"] == 6)
            .unwrap();
        assert_eq!(boundary["node_kind"], "callee_boundary");
        assert_eq!(boundary["boundary_reason"], "external_or_unindexed");

        let reached_edges = read_jsonl_values(&output.outputs.reached_edges);
        let argument_edge = reached_edges
            .iter()
            .find(|row| row["edge_ordinal"] == 6)
            .unwrap();
        assert_eq!(argument_edge["edge_kind"], "call_argument");
        assert_eq!(argument_edge["from_node_id"], "callsite:call:0");
        assert_eq!(argument_edge["to_node_id"], "occurrence:0");
        assert_eq!(argument_edge["argument_index"], 0);

        let boundary_edge = reached_edges
            .iter()
            .find(|row| row["edge_ordinal"] == 8)
            .unwrap();
        assert_eq!(boundary_edge["edge_kind"], "call_resolves_to_boundary");
        assert_eq!(boundary_edge["resolution_reason"], "external_or_unindexed");
        assert_eq!(boundary_edge["boundary_reason"], "external_or_unindexed");

        let paths = read_jsonl_values(&output.outputs.paths);
        let boundary_path = paths
            .iter()
            .find(|row| row["target_node_ordinal"] == 6)
            .unwrap();
        assert_eq!(
            boundary_path["target_node_id"],
            "callee_boundary:boundary:0"
        );
        assert_eq!(boundary_path["target_alias_node_id"], "callee_boundary:0");
        let steps = boundary_path["steps"].as_array().unwrap();
        assert_eq!(steps[0]["step_kind"], "node");
        assert_eq!(steps[0]["node_id"], "callsite:call:0");
        assert_eq!(steps[1]["step_kind"], "edge");
        assert_eq!(steps[1]["edge_kind"], "call_resolves_to_boundary");
        assert_eq!(steps[2]["node_kind"], "callee_boundary");
    }

    #[test]
    fn trace_runner_allow_edge_kind_restricts_traversal() {
        let fixture = trace_fixture("trace-runner-allow-edge-kind", FixtureEdit::None);

        let output = run_trace(&TraceRunRequest {
            trace_graph_manifest: fixture.manifest.clone(),
            out_dir: fixture.root.join("call-argument-only"),
            start: TraceStart::NodeId("callsite:0".to_string()),
            direction: TraceDirection::Forward,
            limits: TraceRunLimits {
                max_depth: 2,
                ..TraceRunLimits::default()
            },
            filters: TraceRunFilters {
                traversal: TraceTraversalFilters {
                    allowed_edge_kinds: Some(vec!["call_argument".to_string()]),
                    allowed_node_kinds: None,
                },
                output: TraceOutputFilters::default(),
            },
        })
        .unwrap();

        assert_eq!(output.manifest.status, TraceRunStatus::Succeeded);
        assert_eq!(
            output
                .manifest
                .filters
                .traversal
                .allowed_edge_kinds
                .as_deref(),
            Some(&["call_argument".to_string()][..])
        );
        let reached = read_jsonl_values(&output.outputs.reached_nodes);
        assert!(reached.iter().any(|row| row["node_ordinal"] == 3));
        assert!(!reached.iter().any(|row| row["node_ordinal"] == 4));
        assert!(!reached.iter().any(|row| row["node_ordinal"] == 6));
        let edges = read_jsonl_values(&output.outputs.reached_edges);
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0]["edge_kind"], "call_argument");

        let output = run_trace(&TraceRunRequest {
            trace_graph_manifest: fixture.manifest.clone(),
            out_dir: fixture.root.join("call-argument-plus-flow"),
            start: TraceStart::NodeId("callsite:0".to_string()),
            direction: TraceDirection::Forward,
            limits: TraceRunLimits {
                max_depth: 2,
                ..TraceRunLimits::default()
            },
            filters: TraceRunFilters {
                traversal: TraceTraversalFilters {
                    allowed_edge_kinds: Some(vec!["call_argument".to_string(), "flow".to_string()]),
                    allowed_node_kinds: None,
                },
                output: TraceOutputFilters::default(),
            },
        })
        .unwrap();
        let reached = read_jsonl_values(&output.outputs.reached_nodes);
        assert!(reached.iter().any(|row| row["node_ordinal"] == 4));
        assert!(!reached.iter().any(|row| row["node_ordinal"] == 6));

        let output = run_trace(&TraceRunRequest {
            trace_graph_manifest: fixture.manifest,
            out_dir: fixture.root.join("no-matching-edge-kind"),
            start: TraceStart::NodeId("callsite:0".to_string()),
            direction: TraceDirection::Forward,
            limits: TraceRunLimits {
                max_depth: 2,
                ..TraceRunLimits::default()
            },
            filters: TraceRunFilters {
                traversal: TraceTraversalFilters {
                    allowed_edge_kinds: Some(vec!["cfg_successor".to_string()]),
                    allowed_node_kinds: None,
                },
                output: TraceOutputFilters::default(),
            },
        })
        .unwrap();
        assert_eq!(output.manifest.status, TraceRunStatus::Succeeded);
        assert_eq!(output.manifest.reached_node_count, 1);
        assert_eq!(output.manifest.reached_edge_count, 0);
        assert_eq!(
            output.manifest.filter_result_reason.as_deref(),
            Some("no_edges_allowed_or_no_matching_path")
        );
    }

    #[test]
    fn trace_runner_output_filters_do_not_break_paths() {
        let fixture = trace_fixture("trace-runner-output-filters", FixtureEdit::None);

        let output = run_trace(&TraceRunRequest {
            trace_graph_manifest: fixture.manifest,
            out_dir: fixture.root.join("run"),
            start: TraceStart::NodeId("callsite:0".to_string()),
            direction: TraceDirection::Forward,
            limits: TraceRunLimits {
                max_depth: 2,
                ..TraceRunLimits::default()
            },
            filters: TraceRunFilters {
                traversal: TraceTraversalFilters::default(),
                output: TraceOutputFilters {
                    node_kinds: Some(vec!["occurrence".to_string()]),
                    edge_kinds: Some(vec!["flow".to_string()]),
                },
            },
        })
        .unwrap();

        let reached_nodes = read_jsonl_values(&output.outputs.reached_nodes);
        assert!(!reached_nodes.is_empty());
        assert!(reached_nodes
            .iter()
            .all(|row| row["node_kind"] == "occurrence"));
        let reached_edges = read_jsonl_values(&output.outputs.reached_edges);
        assert!(!reached_edges.is_empty());
        assert!(reached_edges.iter().all(|row| row["edge_kind"] == "flow"));

        let paths = read_jsonl_values(&output.outputs.paths);
        let target = paths
            .iter()
            .find(|row| row["target_node_ordinal"] == 4)
            .unwrap();
        assert_eq!(target["node_ordinals"], serde_json::json!([5, 3, 4]));
        let steps = target["steps"].as_array().unwrap();
        assert_eq!(steps[0]["node_kind"], "callsite");
        assert_eq!(steps[1]["edge_kind"], "call_argument");
        assert_eq!(steps[2]["node_kind"], "occurrence");
        assert_eq!(steps[3]["edge_kind"], "flow");
        assert_eq!(steps[4]["node_kind"], "occurrence");
    }

    #[test]
    fn trace_runner_rejects_invalid_filter_kind() {
        let fixture = trace_fixture("trace-runner-invalid-filter", FixtureEdit::None);

        let error = run_trace(&TraceRunRequest {
            trace_graph_manifest: fixture.manifest,
            out_dir: fixture.root.join("run"),
            start: TraceStart::NodeId("callsite:0".to_string()),
            direction: TraceDirection::Forward,
            limits: TraceRunLimits::default(),
            filters: TraceRunFilters {
                traversal: TraceTraversalFilters {
                    allowed_edge_kinds: Some(vec!["not_a_real_edge".to_string()]),
                    allowed_node_kinds: None,
                },
                output: TraceOutputFilters::default(),
            },
        })
        .unwrap_err();
        assert_gate_has(&error, "invalid_filter_kind");
    }

    #[test]
    fn trace_runner_golden_basic_flow_forward_and_backward() {
        let fixture = trace_fixture("trace-runner-golden-basic-flow", FixtureEdit::None);

        let forward = run_trace(&TraceRunRequest {
            trace_graph_manifest: fixture.manifest.clone(),
            out_dir: fixture.root.join("forward"),
            start: TraceStart::NodeId("occurrence:0".to_string()),
            direction: TraceDirection::Forward,
            limits: TraceRunLimits {
                max_depth: 1,
                ..TraceRunLimits::default()
            },
            filters: TraceRunFilters {
                traversal: TraceTraversalFilters {
                    allowed_edge_kinds: Some(vec!["flow".to_string()]),
                    allowed_node_kinds: None,
                },
                output: TraceOutputFilters::default(),
            },
        })
        .unwrap();
        assert_eq!(forward.manifest.status, TraceRunStatus::Succeeded);
        assert_eq!(forward.manifest.path_mode, TRACE_PATH_MODE);
        assert_eq!(forward.manifest.reached_node_count, 2);
        assert_eq!(forward.manifest.reached_edge_count, 1);
        assert_eq!(forward.manifest.filter_result_reason, None);
        let reached_nodes = read_jsonl_values(&forward.outputs.reached_nodes);
        assert_eq!(
            compact_node_golden(&reached_nodes),
            vec![
                serde_json::json!([3, "occurrence:0", "occurrence", 0]),
                serde_json::json!([4, "occurrence:1", "occurrence", 1]),
            ]
        );
        let reached_edges = read_jsonl_values(&forward.outputs.reached_edges);
        assert_eq!(
            compact_edge_golden(&reached_edges),
            vec![serde_json::json!([
                4,
                "flow",
                "occurrence:0",
                "occurrence:1"
            ])]
        );
        let paths = read_jsonl_values(&forward.outputs.paths);
        let target = paths
            .iter()
            .find(|row| row["target_node_ordinal"] == 4)
            .unwrap();
        assert_eq!(target["path_mode"], TRACE_PATH_MODE);
        assert_eq!(target["node_ordinals"], serde_json::json!([3, 4]));
        assert_eq!(target["edge_ordinals"], serde_json::json!([4]));

        let backward = run_trace(&TraceRunRequest {
            trace_graph_manifest: fixture.manifest,
            out_dir: fixture.root.join("backward"),
            start: TraceStart::NodeId("occurrence:1".to_string()),
            direction: TraceDirection::Backward,
            limits: TraceRunLimits {
                max_depth: 1,
                ..TraceRunLimits::default()
            },
            filters: TraceRunFilters {
                traversal: TraceTraversalFilters {
                    allowed_edge_kinds: Some(vec!["flow".to_string()]),
                    allowed_node_kinds: None,
                },
                output: TraceOutputFilters::default(),
            },
        })
        .unwrap();
        assert_eq!(backward.manifest.status, TraceRunStatus::Succeeded);
        let paths = read_jsonl_values(&backward.outputs.paths);
        let source = paths
            .iter()
            .find(|row| row["target_node_ordinal"] == 3)
            .unwrap();
        assert_eq!(source["node_ordinals"], serde_json::json!([4, 3]));
        assert_eq!(source["edge_ordinals"], serde_json::json!([4]));
    }

    #[test]
    fn trace_runner_golden_cfg_containment() {
        let fixture = trace_fixture("trace-runner-golden-cfg-containment", FixtureEdit::None);

        let output = run_trace(&TraceRunRequest {
            trace_graph_manifest: fixture.manifest.clone(),
            out_dir: fixture.root.join("function-forward"),
            start: TraceStart::NodeId("function:0".to_string()),
            direction: TraceDirection::Forward,
            limits: TraceRunLimits {
                max_depth: 2,
                ..TraceRunLimits::default()
            },
            filters: TraceRunFilters {
                traversal: TraceTraversalFilters {
                    allowed_edge_kinds: Some(vec![
                        "function_contains_cfg_block".to_string(),
                        "cfg_block_contains_cfg_element".to_string(),
                    ]),
                    allowed_node_kinds: None,
                },
                output: TraceOutputFilters::default(),
            },
        })
        .unwrap();
        assert_eq!(output.manifest.status, TraceRunStatus::Succeeded);
        let reached_nodes = read_jsonl_values(&output.outputs.reached_nodes);
        assert_eq!(
            compact_node_golden(&reached_nodes),
            vec![
                serde_json::json!([0, "function:function:caller", "function", 0]),
                serde_json::json!([1, "cfg_block:cfg_block:0", "cfg_block", 1]),
                serde_json::json!([2, "cfg_element:cfg_element:0", "cfg_element", 2]),
            ]
        );
        let paths = read_jsonl_values(&output.outputs.paths);
        let cfg_element = paths
            .iter()
            .find(|row| row["target_node_ordinal"] == 2)
            .unwrap();
        assert_eq!(cfg_element["node_ordinals"], serde_json::json!([0, 1, 2]));
        assert_eq!(cfg_element["edge_ordinals"], serde_json::json!([0, 1]));

        let backward = run_trace(&TraceRunRequest {
            trace_graph_manifest: fixture.manifest,
            out_dir: fixture.root.join("cfg-element-backward"),
            start: TraceStart::NodeId("cfg_element:0".to_string()),
            direction: TraceDirection::Backward,
            limits: TraceRunLimits {
                max_depth: 2,
                ..TraceRunLimits::default()
            },
            filters: TraceRunFilters {
                traversal: TraceTraversalFilters {
                    allowed_edge_kinds: Some(vec![
                        "function_contains_cfg_block".to_string(),
                        "cfg_block_contains_cfg_element".to_string(),
                    ]),
                    allowed_node_kinds: None,
                },
                output: TraceOutputFilters::default(),
            },
        })
        .unwrap();
        let paths = read_jsonl_values(&backward.outputs.paths);
        let function = paths
            .iter()
            .find(|row| row["target_node_ordinal"] == 0)
            .unwrap();
        assert_eq!(function["node_ordinals"], serde_json::json!([2, 1, 0]));
        assert_eq!(function["edge_ordinals"], serde_json::json!([1, 0]));
    }

    #[test]
    fn trace_runner_golden_call_argument_order() {
        let fixture = trace_fixture(
            "trace-runner-golden-call-argument-order",
            FixtureEdit::TwoCallArguments,
        );

        let output = run_trace(&TraceRunRequest {
            trace_graph_manifest: fixture.manifest,
            out_dir: fixture.root.join("run"),
            start: TraceStart::NodeId("callsite:0".to_string()),
            direction: TraceDirection::Forward,
            limits: TraceRunLimits {
                max_depth: 1,
                ..TraceRunLimits::default()
            },
            filters: TraceRunFilters {
                traversal: TraceTraversalFilters {
                    allowed_edge_kinds: Some(vec!["call_argument".to_string()]),
                    allowed_node_kinds: None,
                },
                output: TraceOutputFilters::default(),
            },
        })
        .unwrap();

        assert_eq!(output.manifest.status, TraceRunStatus::Succeeded);
        let edges = read_jsonl_values(&output.outputs.reached_edges);
        assert_eq!(
            edges
                .iter()
                .map(|row| serde_json::json!([
                    row["edge_ordinal"],
                    row["edge_kind"],
                    row["to_node_id"],
                    row["argument_index"],
                ]))
                .collect::<Vec<_>>(),
            vec![
                serde_json::json!([6, "call_argument", "occurrence:0", 0]),
                serde_json::json!([9, "call_argument", "occurrence:1", 1]),
            ]
        );
    }

    #[test]
    fn trace_runner_golden_call_resolution_function_and_boundary() {
        let fixture = trace_fixture("trace-runner-golden-call-resolution", FixtureEdit::None);

        let output = run_trace(&TraceRunRequest {
            trace_graph_manifest: fixture.manifest,
            out_dir: fixture.root.join("run"),
            start: TraceStart::NodeId("callsite:0".to_string()),
            direction: TraceDirection::Forward,
            limits: TraceRunLimits {
                max_depth: 1,
                ..TraceRunLimits::default()
            },
            filters: TraceRunFilters {
                traversal: TraceTraversalFilters {
                    allowed_edge_kinds: Some(vec![
                        "call_resolves_to_function".to_string(),
                        "call_resolves_to_boundary".to_string(),
                    ]),
                    allowed_node_kinds: None,
                },
                output: TraceOutputFilters::default(),
            },
        })
        .unwrap();

        assert_eq!(output.manifest.status, TraceRunStatus::Succeeded);
        let edges = read_jsonl_values(&output.outputs.reached_edges);
        assert_eq!(
            edges
                .iter()
                .map(|row| serde_json::json!([
                    row["edge_ordinal"],
                    row["edge_kind"],
                    row["to_node_id"],
                    row["resolution_reason"],
                    row["boundary_reason"],
                ]))
                .collect::<Vec<_>>(),
            vec![
                serde_json::json!([
                    7,
                    "call_resolves_to_function",
                    "function:function:callee",
                    "direct",
                    null
                ]),
                serde_json::json!([
                    8,
                    "call_resolves_to_boundary",
                    "callee_boundary:boundary:0",
                    "external_or_unindexed",
                    "external_or_unindexed"
                ]),
            ]
        );
        let boundary = read_jsonl_values(&output.outputs.reached_nodes)
            .into_iter()
            .find(|row| row["node_kind"] == "callee_boundary")
            .unwrap();
        assert_eq!(boundary["boundary_reason"], "external_or_unindexed");
    }

    #[test]
    fn trace_runner_golden_cycle_seen_and_filter_outputs() {
        let fixture = trace_fixture("trace-runner-golden-cycle", FixtureEdit::Cycle);

        let output = run_trace(&TraceRunRequest {
            trace_graph_manifest: fixture.manifest.clone(),
            out_dir: fixture.root.join("cycle-run"),
            start: TraceStart::NodeId("occurrence:0".to_string()),
            direction: TraceDirection::Forward,
            limits: TraceRunLimits {
                max_depth: 8,
                ..TraceRunLimits::default()
            },
            filters: TraceRunFilters {
                traversal: TraceTraversalFilters {
                    allowed_edge_kinds: Some(vec!["flow".to_string()]),
                    allowed_node_kinds: None,
                },
                output: TraceOutputFilters::default(),
            },
        })
        .unwrap();
        assert_eq!(output.manifest.status, TraceRunStatus::Succeeded);
        assert_eq!(output.manifest.reached_node_count, 2);
        assert_eq!(output.manifest.reached_edge_count, 2);
        let paths = read_jsonl_values(&output.outputs.paths);
        let mut seen_targets = HashSet::new();
        for path in &paths {
            assert!(seen_targets.insert(path["target_node_ordinal"].as_u64().unwrap()));
        }
        let occurrence_one = paths
            .iter()
            .find(|row| row["target_node_ordinal"] == 4)
            .unwrap();
        assert_eq!(occurrence_one["node_ordinals"], serde_json::json!([3, 4]));

        let filtered = run_trace(&TraceRunRequest {
            trace_graph_manifest: fixture.manifest,
            out_dir: fixture.root.join("output-filter-run"),
            start: TraceStart::NodeId("callsite:0".to_string()),
            direction: TraceDirection::Forward,
            limits: TraceRunLimits {
                max_depth: 2,
                ..TraceRunLimits::default()
            },
            filters: TraceRunFilters {
                traversal: TraceTraversalFilters::default(),
                output: TraceOutputFilters {
                    node_kinds: Some(vec!["occurrence".to_string()]),
                    edge_kinds: Some(vec!["flow".to_string()]),
                },
            },
        })
        .unwrap();
        let reached_nodes = read_jsonl_values(&filtered.outputs.reached_nodes);
        assert!(reached_nodes
            .iter()
            .all(|row| row["node_kind"] == "occurrence"));
        let reached_edges = read_jsonl_values(&filtered.outputs.reached_edges);
        assert!(reached_edges.iter().all(|row| row["edge_kind"] == "flow"));
        let paths = read_jsonl_values(&filtered.outputs.paths);
        let target = paths
            .iter()
            .find(|row| row["target_node_ordinal"] == 4)
            .unwrap();
        assert_eq!(target["node_ordinals"], serde_json::json!([5, 3, 4]));
        assert_eq!(target["edge_ordinals"], serde_json::json!([6, 4]));
    }

    #[test]
    fn trace_runner_degrades_missing_or_bad_explanation_tables_without_failing() {
        let fixture = trace_fixture("trace-runner-missing-cfg-link", FixtureEdit::MissingCfgLink);
        let output = run_trace(&TraceRunRequest {
            trace_graph_manifest: fixture.manifest,
            out_dir: fixture.root.join("run"),
            start: TraceStart::NodeId("callsite:0".to_string()),
            direction: TraceDirection::Forward,
            limits: TraceRunLimits::default(),
            filters: TraceRunFilters::default(),
        })
        .unwrap();
        assert_ne!(output.manifest.status, TraceRunStatus::Failed);
        assert_eq!(output.manifest.structural_diagnostic_count, 0);
        assert!(output.manifest.explanation_degraded_count > 0);
        let diagnostics = read_jsonl_values(&output.outputs.diagnostics);
        assert!(diagnostics
            .iter()
            .any(|row| row["kind"] == "cfg_link_table_unavailable"));

        let fixture = trace_fixture("trace-runner-bad-cfg-link", FixtureEdit::BadCfgLinkHash);
        let output = run_trace(&TraceRunRequest {
            trace_graph_manifest: fixture.manifest,
            out_dir: fixture.root.join("run"),
            start: TraceStart::NodeId("callsite:0".to_string()),
            direction: TraceDirection::Forward,
            limits: TraceRunLimits::default(),
            filters: TraceRunFilters::default(),
        })
        .unwrap();
        assert_ne!(output.manifest.status, TraceRunStatus::Failed);
        assert_eq!(output.manifest.structural_diagnostic_count, 0);
        assert!(output.manifest.explanation_degraded_count > 0);
    }

    #[test]
    fn trace_runner_backward_reaches_flow_source() {
        let fixture = trace_fixture("trace-runner-backward", FixtureEdit::None);

        let output = run_trace(&TraceRunRequest {
            trace_graph_manifest: fixture.manifest,
            out_dir: fixture.root.join("run"),
            start: TraceStart::NodeOrdinal(4),
            direction: TraceDirection::Backward,
            limits: TraceRunLimits {
                max_depth: 1,
                ..TraceRunLimits::default()
            },
            filters: TraceRunFilters::default(),
        })
        .unwrap();

        assert_eq!(output.manifest.status, TraceRunStatus::SucceededWithLimit);
        let paths = read_jsonl_values(&output.outputs.paths);
        let source = paths.iter().find(|row| row["target_ordinal"] == 3).unwrap();
        assert_eq!(source["node_ordinals"], serde_json::json!([4, 3]));
        assert_eq!(source["edge_ordinals"], serde_json::json!([4]));
    }

    #[test]
    fn trace_runner_reaches_cfg_containment_and_call_edges() {
        let fixture = trace_fixture("trace-runner-containment", FixtureEdit::None);

        let output = run_trace(&TraceRunRequest {
            trace_graph_manifest: fixture.manifest.clone(),
            out_dir: fixture.root.join("run"),
            start: TraceStart::NodeOrdinal(0),
            direction: TraceDirection::Forward,
            limits: TraceRunLimits {
                max_depth: 3,
                ..TraceRunLimits::default()
            },
            filters: TraceRunFilters::default(),
        })
        .unwrap();

        assert_eq!(output.manifest.status, TraceRunStatus::SucceededWithLimit);
        let reached = read_jsonl_values(&output.outputs.reached_nodes);
        assert!(reached.iter().any(|row| row["ordinal"] == 2));
        let call_output = run_trace(&TraceRunRequest {
            trace_graph_manifest: fixture.manifest,
            out_dir: fixture.root.join("call-run"),
            start: TraceStart::NodeOrdinal(5),
            direction: TraceDirection::Forward,
            limits: TraceRunLimits {
                max_depth: 1,
                ..TraceRunLimits::default()
            },
            filters: TraceRunFilters::default(),
        })
        .unwrap();
        let edges = read_jsonl_values(&call_output.outputs.reached_edges);
        let edge_ordinals = edges
            .iter()
            .map(|row| row["edge_ordinal"].as_u64().unwrap())
            .collect::<Vec<_>>();
        assert!(edge_ordinals.contains(&6));
        assert!(edge_ordinals.contains(&7));
        assert!(edge_ordinals.contains(&8));
        assert_eq!(
            edges.iter().find(|row| row["edge_ordinal"] == 6).unwrap()["kind"],
            "call_argument"
        );
    }

    #[test]
    fn trace_runner_cycle_uses_seen_and_single_predecessor_paths() {
        let fixture = trace_fixture("trace-runner-cycle", FixtureEdit::Cycle);

        let output = run_trace(&TraceRunRequest {
            trace_graph_manifest: fixture.manifest,
            out_dir: fixture.root.join("run"),
            start: TraceStart::NodeOrdinal(3),
            direction: TraceDirection::Forward,
            limits: TraceRunLimits {
                max_depth: 8,
                ..TraceRunLimits::default()
            },
            filters: TraceRunFilters::default(),
        })
        .unwrap();

        assert_eq!(output.manifest.status, TraceRunStatus::Succeeded);
        let paths = read_jsonl_values(&output.outputs.paths);
        let mut seen_targets = HashSet::new();
        for path in paths {
            assert!(seen_targets.insert(path["target_ordinal"].as_u64().unwrap()));
        }
    }

    #[test]
    fn trace_runner_limits_are_succeeded_with_limit() {
        let fixture = trace_fixture("trace-runner-limits", FixtureEdit::None);

        let output = run_trace(&TraceRunRequest {
            trace_graph_manifest: fixture.manifest.clone(),
            out_dir: fixture.root.join("nodes-limit"),
            start: TraceStart::NodeOrdinal(0),
            direction: TraceDirection::Forward,
            limits: TraceRunLimits {
                max_nodes: 1,
                ..TraceRunLimits::default()
            },
            filters: TraceRunFilters::default(),
        })
        .unwrap();
        assert_eq!(output.manifest.status, TraceRunStatus::SucceededWithLimit);
        assert_eq!(output.manifest.stopped_by.as_deref(), Some("max_nodes"));

        let output = run_trace(&TraceRunRequest {
            trace_graph_manifest: fixture.manifest.clone(),
            out_dir: fixture.root.join("edges-limit"),
            start: TraceStart::NodeOrdinal(0),
            direction: TraceDirection::Forward,
            limits: TraceRunLimits {
                max_edges: 1,
                ..TraceRunLimits::default()
            },
            filters: TraceRunFilters::default(),
        })
        .unwrap();
        assert_eq!(output.manifest.status, TraceRunStatus::SucceededWithLimit);
        assert_eq!(output.manifest.stopped_by.as_deref(), Some("max_edges"));

        let output = run_trace(&TraceRunRequest {
            trace_graph_manifest: fixture.manifest,
            out_dir: fixture.root.join("timeout-limit"),
            start: TraceStart::NodeOrdinal(0),
            direction: TraceDirection::Forward,
            limits: TraceRunLimits {
                timeout_ms: 0,
                ..TraceRunLimits::default()
            },
            filters: TraceRunFilters::default(),
        })
        .unwrap();
        assert_eq!(output.manifest.status, TraceRunStatus::SucceededWithLimit);
        assert_eq!(output.manifest.stopped_by.as_deref(), Some("timeout"));
    }

    #[test]
    fn trace_runner_rejects_bad_binary_inputs() {
        let fixture = trace_fixture("trace-runner-bad-magic", FixtureEdit::BadNodeMagic);
        let error = run_trace(&TraceRunRequest {
            trace_graph_manifest: fixture.manifest,
            out_dir: fixture.root.join("run"),
            start: TraceStart::NodeOrdinal(0),
            direction: TraceDirection::Forward,
            limits: TraceRunLimits::default(),
            filters: TraceRunFilters::default(),
        })
        .unwrap_err();
        assert_gate_has(&error, "trace_core_graph_unreadable");

        let fixture = trace_fixture("trace-runner-bad-hash", FixtureEdit::BadEdgeHash);
        let error = run_trace(&TraceRunRequest {
            trace_graph_manifest: fixture.manifest,
            out_dir: fixture.root.join("run"),
            start: TraceStart::NodeOrdinal(0),
            direction: TraceDirection::Forward,
            limits: TraceRunLimits::default(),
            filters: TraceRunFilters::default(),
        })
        .unwrap_err();
        assert_gate_has(&error, "trace_core_graph_unreadable");

        let fixture = trace_fixture("trace-runner-bad-endpoint", FixtureEdit::BadEdgeEndpoint);
        let error = run_trace(&TraceRunRequest {
            trace_graph_manifest: fixture.manifest,
            out_dir: fixture.root.join("run"),
            start: TraceStart::NodeOrdinal(0),
            direction: TraceDirection::Forward,
            limits: TraceRunLimits::default(),
            filters: TraceRunFilters::default(),
        })
        .unwrap_err();
        assert_gate_has(&error, "trace_core_graph_unreadable");
    }

    #[test]
    fn trace_runner_rejects_failed_manifest_and_missing_start() {
        let fixture = trace_fixture("trace-runner-failed-manifest", FixtureEdit::FailedManifest);
        let error = run_trace(&TraceRunRequest {
            trace_graph_manifest: fixture.manifest,
            out_dir: fixture.root.join("run"),
            start: TraceStart::NodeOrdinal(0),
            direction: TraceDirection::Forward,
            limits: TraceRunLimits::default(),
            filters: TraceRunFilters::default(),
        })
        .unwrap_err();
        assert_gate_has(&error, "trace_graph_not_succeeded");

        let fixture = trace_fixture("trace-runner-missing-start", FixtureEdit::None);
        let error = run_trace(&TraceRunRequest {
            trace_graph_manifest: fixture.manifest,
            out_dir: fixture.root.join("run"),
            start: TraceStart::NodeOrdinal(999),
            direction: TraceDirection::Forward,
            limits: TraceRunLimits::default(),
            filters: TraceRunFilters::default(),
        })
        .unwrap_err();
        assert_gate_has(&error, "start_node_not_found");
    }

    #[test]
    fn trace_runner_rejects_invalid_and_missing_node_id() {
        let fixture = trace_fixture("trace-runner-invalid-node-id", FixtureEdit::None);
        let error = run_trace(&TraceRunRequest {
            trace_graph_manifest: fixture.manifest.clone(),
            out_dir: fixture.root.join("invalid"),
            start: TraceStart::NodeId("symbol:foo".to_string()),
            direction: TraceDirection::Forward,
            limits: TraceRunLimits::default(),
            filters: TraceRunFilters::default(),
        })
        .unwrap_err();
        assert_gate_has(&error, "invalid_node_id");

        let error = run_trace(&TraceRunRequest {
            trace_graph_manifest: fixture.manifest,
            out_dir: fixture.root.join("missing"),
            start: TraceStart::NodeId("occurrence:999".to_string()),
            direction: TraceDirection::Forward,
            limits: TraceRunLimits::default(),
            filters: TraceRunFilters::default(),
        })
        .unwrap_err();
        assert_gate_has(&error, "start_node_not_found");
    }

    struct TraceRunnerFixture {
        root: PathBuf,
        manifest: PathBuf,
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum FixtureEdit {
        None,
        Cycle,
        BadNodeMagic,
        BadEdgeHash,
        BadEdgeEndpoint,
        FailedManifest,
        MissingCfgLink,
        BadCfgLinkHash,
        TwoCallArguments,
    }

    fn trace_fixture(name: &str, edit: FixtureEdit) -> TraceRunnerFixture {
        let root = tempfile_dir(name);
        let trace_outputs = TraceGraphOutputPaths::under(&root.join("trace"));
        fs::create_dir_all(&trace_outputs.compact.dir).unwrap();
        let nodes = vec![
            (0, 1, "function:function:caller", None),
            (1, 2, "cfg_block:cfg_block:0", None),
            (2, 3, "cfg_element:cfg_element:0", None),
            (3, 4, "occurrence:0", Some("0")),
            (4, 4, "occurrence:1", Some("1")),
            (5, 5, "callsite:call:0", None),
            (6, 6, "callee_boundary:boundary:0", None),
            (7, 1, "function:function:callee", None),
        ];
        let mut edges = vec![
            (0, 0, 1, 1, None),
            (1, 1, 2, 2, None),
            (2, 2, 3, 3, None),
            (3, 2, 4, 3, None),
            (4, 3, 4, 5, Some("flow:e0")),
            (5, 2, 5, 6, None),
            (6, 5, 3, 7, None),
            (7, 5, 7, 8, None),
            (8, 5, 6, 9, None),
        ];
        if edit == FixtureEdit::Cycle {
            edges.push((9, 4, 3, 5, Some("flow:cycle")));
        }
        if edit == FixtureEdit::TwoCallArguments {
            edges.push((9, 5, 4, 7, None));
        }
        if edit == FixtureEdit::BadEdgeEndpoint {
            edges.push((9, 4, 99, 5, Some("flow:bad")));
        }
        write_node_table_test(
            &trace_outputs.compact.node_table_bin,
            &nodes,
            edit == FixtureEdit::BadNodeMagic,
        );
        write_edge_table_test(
            &trace_outputs.compact.edge_table_bin,
            &edges,
            edit == FixtureEdit::BadEdgeHash,
        );
        if edit != FixtureEdit::MissingCfgLink {
            write_cfg_link_table_test(
                &trace_outputs.compact.cfg_link_table_bin,
                edit == FixtureEdit::BadCfgLinkHash,
            );
        }
        write_callsite_table_test(
            &trace_outputs.compact.callsite_table_bin,
            edit == FixtureEdit::TwoCallArguments,
        );
        write_call_argument_table_test(
            &trace_outputs.compact.call_argument_table_bin,
            edit == FixtureEdit::TwoCallArguments,
        );
        write_call_resolution_table_test(&trace_outputs.compact.call_resolution_table_bin);
        write_json_pretty_test(
            &trace_outputs.compact.manifest,
            &TraceCompactManifest {
                schema_version: TRACE_GRAPH_SCHEMA_VERSION,
                generator_version: "trace_graph_compact_v1".to_string(),
                output_mode: "compact".to_string(),
                node_count: nodes.len(),
                edge_count: edges.len(),
                function_count: 2,
                cfg_block_count: 1,
                cfg_element_count: 1,
                occurrence_count: 2,
                callsite_count: 1,
                callee_boundary_count: 1,
                artifacts: BTreeMap::new(),
                binary_tables: BTreeMap::new(),
                phase_timings: BTreeMap::new(),
                full_trace_jsonl_emitted: false,
                keysets_emitted: false,
            },
        );
        write_jsonl_test(
            &trace_outputs.compact.boundary_index,
            &[serde_json::json!({
                "node_ordinal": 6,
                "node_id": "callee_boundary:boundary:0",
                "reason": "external_or_unindexed",
                "callee_usr": "c:@external",
                "callee_name": "external"
            })],
        );
        write_jsonl_test(
            &trace_outputs.compact.occurrence_trace_index,
            &[
                serde_json::json!({"node_ordinal": 3, "occurrence_ordinal": 0}),
                serde_json::json!({"node_ordinal": 4, "occurrence_ordinal": 1}),
            ],
        );
        let flow_edges_path = root.join("flow_edges.jsonl");
        write_jsonl_test(
            &flow_edges_path,
            &[serde_json::json!({
                "edge_id": "flow:e0",
                "confidence": "interprocedural_summary",
                "call_id": "call:0",
                "summary_id": "summary:0"
            })],
        );
        let flow_edges_bytes = fs::metadata(&flow_edges_path).unwrap().len();
        let manifest = TraceGraphManifest {
            schema_version: TRACE_GRAPH_SCHEMA_VERSION,
            graph_type: "compiler_verified_trace_graph".to_string(),
            output_mode: "compact".to_string(),
            status: if edit == FixtureEdit::FailedManifest {
                TraceGraphStatus::Failed
            } else {
                TraceGraphStatus::Succeeded
            },
            failure_reason: None,
            input_program_graph_manifest: root.join("program_graph_manifest.json"),
            input_program_graph_manifest_sha256: "unused".to_string(),
            outputs: trace_outputs.clone(),
            trace_compact_manifest: Some(trace_outputs.compact.manifest.clone()),
            full_trace_jsonl_emitted: false,
            trace_keysets_emitted: false,
            node_count: nodes.len(),
            edge_count: edges.len(),
            function_count: 2,
            cfg_block_count: 1,
            cfg_element_count: 1,
            occurrence_count: 2,
            callsite_count: 1,
            callee_boundary_count: 1,
            callee_boundary_by_reason: BTreeMap::new(),
            blocking_defect_count: 0,
            unanchored_component_count: 0,
            diagnostics_count: 0,
            integrity: TraceGraphIntegritySummary {
                node_count: nodes.len(),
                edge_count: edges.len(),
                callsite_count: 1,
                callee_boundary_count: 1,
                callee_boundary_by_reason: BTreeMap::new(),
                disconnected_component_count: 1,
                unanchored_component_count: 0,
                graph_edge_missing_endpoint_count: 0,
                blocking_defect_count: 0,
            },
            used_artifacts: BTreeMap::from([(
                "flow_edges".to_string(),
                crate::trace_graph::TraceGraphArtifactInfo {
                    path: flow_edges_path,
                    sha256: "unused".to_string(),
                    sha256_kind: "file_sha256".to_string(),
                    bytes: flow_edges_bytes,
                    row_count: Some(1),
                },
            )]),
            phase_timings: Vec::<TraceGraphPhaseTiming>::new(),
            artifact_bytes: BTreeMap::new(),
            artifact_sha256: BTreeMap::new(),
            row_counts: BTreeMap::new(),
            compact_artifact_bytes: BTreeMap::new(),
            compact_artifact_sha256: BTreeMap::new(),
            compact_row_counts: BTreeMap::new(),
            compact_phase_timings: BTreeMap::new(),
        };
        let manifest_path = trace_outputs.manifest.clone();
        write_json_pretty_test(&manifest_path, &manifest);
        TraceRunnerFixture {
            root,
            manifest: manifest_path,
        }
    }

    fn write_node_table_test(
        path: &Path,
        rows: &[(usize, u8, &str, Option<&str>)],
        bad_magic: bool,
    ) {
        let mut payload = Vec::new();
        for (ordinal, kind, node_id, primary_id) in rows {
            write_u64_test(&mut payload, *ordinal as u64);
            payload.push(*kind);
            write_str_test(&mut payload, node_id);
            write_optional_str_test(&mut payload, *primary_id);
        }
        write_binary_test(
            path,
            TRACE_NODE_RECORD_KIND,
            TRACE_BINARY_VARIABLE_RECORD_SIZE,
            TRACE_NODE_TABLE_SCHEMA,
            rows.len() as u64,
            &payload,
            bad_magic,
            false,
        );
    }

    fn write_edge_table_test(
        path: &Path,
        rows: &[(usize, usize, usize, u8, Option<&str>)],
        bad_hash: bool,
    ) {
        let mut payload = Vec::new();
        for (ordinal, from, to, kind, payload_ref) in rows {
            write_u64_test(&mut payload, *ordinal as u64);
            write_u64_test(&mut payload, *from as u64);
            write_u64_test(&mut payload, *to as u64);
            payload.push(*kind);
            write_optional_str_test(&mut payload, *payload_ref);
        }
        write_binary_test(
            path,
            TRACE_EDGE_RECORD_KIND,
            TRACE_BINARY_VARIABLE_RECORD_SIZE,
            TRACE_EDGE_TABLE_SCHEMA,
            rows.len() as u64,
            &payload,
            false,
            bad_hash,
        );
    }

    fn write_cfg_link_table_test(path: &Path, bad_hash: bool) {
        let mut payload = Vec::new();
        write_u64_test(&mut payload, 2);
        write_u64_test(&mut payload, 1);
        write_u64_test(&mut payload, 0);
        write_u64_test(&mut payload, 10);
        write_u64_test(&mut payload, 123);
        write_u32_test(&mut payload, 11);
        write_u32_test(&mut payload, 12);
        write_u32_test(
            &mut payload,
            TRACE_FLAG_HAS_CFG_ELEMENT
                | TRACE_FLAG_HAS_CFG_BLOCK
                | TRACE_FLAG_HAS_FUNCTION
                | TRACE_FLAG_HAS_TU
                | TRACE_FLAG_HAS_SOURCE_SPAN,
        );
        write_binary_test(
            path,
            TRACE_CFG_LINK_RECORD_KIND,
            TRACE_CFG_LINK_RECORD_SIZE,
            TRACE_CFG_LINK_TABLE_SCHEMA,
            1,
            &payload,
            false,
            bad_hash,
        );
    }

    fn write_callsite_table_test(path: &Path, two_arguments: bool) {
        let mut payload = Vec::new();
        write_u64_test(&mut payload, 5);
        write_u64_test(&mut payload, 2);
        write_u64_test(&mut payload, 0);
        write_u64_test(&mut payload, 10);
        write_u64_test(&mut payload, 0);
        write_u32_test(&mut payload, if two_arguments { 2 } else { 1 });
        write_u64_test(&mut payload, 0);
        write_u32_test(&mut payload, 2);
        write_u32_test(
            &mut payload,
            TRACE_FLAG_HAS_CFG_ELEMENT | TRACE_FLAG_HAS_FUNCTION | TRACE_FLAG_HAS_TU,
        );
        write_binary_test(
            path,
            TRACE_CALLSITE_RECORD_KIND,
            TRACE_CALLSITE_RECORD_SIZE,
            TRACE_CALLSITE_TABLE_SCHEMA,
            1,
            &payload,
            false,
            false,
        );
    }

    fn write_call_argument_table_test(path: &Path, two_arguments: bool) {
        let mut payload = Vec::new();
        write_u64_test(&mut payload, 5);
        write_u32_test(&mut payload, 0);
        write_u64_test(&mut payload, 0);
        write_u32_test(&mut payload, 0);
        if two_arguments {
            write_u64_test(&mut payload, 5);
            write_u32_test(&mut payload, 1);
            write_u64_test(&mut payload, 1);
            write_u32_test(&mut payload, 0);
        }
        write_binary_test(
            path,
            TRACE_CALL_ARGUMENT_RECORD_KIND,
            TRACE_CALL_ARGUMENT_RECORD_SIZE,
            TRACE_CALL_ARGUMENT_TABLE_SCHEMA,
            if two_arguments { 2 } else { 1 },
            &payload,
            false,
            false,
        );
    }

    fn write_call_resolution_table_test(path: &Path) {
        let mut payload = Vec::new();
        write_u64_test(&mut payload, 5);
        write_u32_test(&mut payload, TRACE_CALL_TARGET_FUNCTION);
        write_u64_test(&mut payload, 7);
        write_u32_test(&mut payload, TRACE_CALL_REASON_DIRECT);
        write_u32_test(&mut payload, 0);
        write_u64_test(&mut payload, 5);
        write_u32_test(&mut payload, TRACE_CALL_TARGET_BOUNDARY);
        write_u64_test(&mut payload, 6);
        write_u32_test(&mut payload, TRACE_CALL_REASON_EXTERNAL_OR_UNINDEXED);
        write_u32_test(&mut payload, 0);
        write_binary_test(
            path,
            TRACE_CALL_RESOLUTION_RECORD_KIND,
            TRACE_CALL_RESOLUTION_RECORD_SIZE,
            TRACE_CALL_RESOLUTION_TABLE_SCHEMA,
            2,
            &payload,
            false,
            false,
        );
    }

    fn write_binary_test(
        path: &Path,
        record_kind: u32,
        record_size: u32,
        schema: &str,
        record_count: u64,
        payload: &[u8],
        bad_magic: bool,
        bad_hash: bool,
    ) {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(if bad_magic {
            b"BAD!"
        } else {
            TRACE_BINARY_MAGIC
        });
        write_u32_test(&mut bytes, TRACE_BINARY_FORMAT_VERSION);
        write_u32_test(&mut bytes, record_kind);
        write_u32_test(&mut bytes, record_size);
        write_u64_test(&mut bytes, record_count);
        write_u32_test(&mut bytes, TRACE_BINARY_ENDIAN_LITTLE);
        bytes.extend_from_slice(&trace_binary_schema_hash(schema));
        let mut digest = [0_u8; 32];
        digest.copy_from_slice(&Sha256::digest(payload));
        if bad_hash {
            digest[0] ^= 0xff;
        }
        bytes.extend_from_slice(&digest);
        bytes.extend_from_slice(payload);
        fs::write(path, bytes).unwrap();
    }

    fn write_u32_test(bytes: &mut Vec<u8>, value: u32) {
        bytes.extend_from_slice(&value.to_le_bytes());
    }

    fn write_u64_test(bytes: &mut Vec<u8>, value: u64) {
        bytes.extend_from_slice(&value.to_le_bytes());
    }

    fn write_str_test(bytes: &mut Vec<u8>, value: &str) {
        write_u32_test(bytes, value.len() as u32);
        bytes.extend_from_slice(value.as_bytes());
    }

    fn write_optional_str_test(bytes: &mut Vec<u8>, value: Option<&str>) {
        match value {
            Some(value) => {
                bytes.push(1);
                write_str_test(bytes, value);
            }
            None => bytes.push(0),
        }
    }

    fn read_jsonl_values(path: &Path) -> Vec<Value> {
        fs::read_to_string(path)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    fn compact_node_golden(rows: &[Value]) -> Vec<Value> {
        rows.iter()
            .map(|row| {
                serde_json::json!([
                    row["node_ordinal"],
                    row["canonical_node_id"],
                    row["node_kind"],
                    row["depth"],
                ])
            })
            .collect()
    }

    fn compact_edge_golden(rows: &[Value]) -> Vec<Value> {
        rows.iter()
            .map(|row| {
                serde_json::json!([
                    row["edge_ordinal"],
                    row["edge_kind"],
                    row["from_node_id"],
                    row["to_node_id"],
                ])
            })
            .collect()
    }

    fn assert_gate_has(error: &TraceRunError, kind: &str) {
        let TraceRunError::Gate { diagnostics } = error else {
            panic!("expected gate error");
        };
        assert!(diagnostics.iter().any(|diagnostic| diagnostic.kind == kind));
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
