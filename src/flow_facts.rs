use crate::compile_db::{normalize_path, CompileDbError};
use serde::{Deserialize, Serialize};
use std::error::Error;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const FLOW_SCHEMA_VERSION: u32 = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowFactDumpRequest {
    pub project_root: PathBuf,
    pub compile_db_path: PathBuf,
    pub out_dir: PathBuf,
    pub tool_runner: FlowToolRunner,
    pub tool_path: Option<PathBuf>,
    pub wsl_tool_path: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FlowAnalysisWorld {
    #[default]
    OpenWorld,
    ClosedProgram,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct FlowExecutionOptions {
    pub shard_size: Option<usize>,
    pub jobs: usize,
    pub resume: bool,
    #[serde(default)]
    pub analysis_world: FlowAnalysisWorld,
}

impl Default for FlowExecutionOptions {
    fn default() -> Self {
        Self {
            shard_size: None,
            jobs: 1,
            resume: false,
            analysis_world: FlowAnalysisWorld::OpenWorld,
        }
    }
}

pub fn dump_flow_facts(request: &FlowFactDumpRequest) -> Result<FlowFactDumpOutput, FlowFactError> {
    dump_flow_facts_with_options(request, &FlowExecutionOptions::default())
}

pub fn dump_flow_facts_with_options(
    request: &FlowFactDumpRequest,
    options: &FlowExecutionOptions,
) -> Result<FlowFactDumpOutput, FlowFactError> {
    if options.jobs == 0 {
        return Err(FlowFactError::InvalidExecutionOptions(
            "jobs must be greater than zero".to_string(),
        ));
    }
    if request.tool_runner == FlowToolRunner::Wsl {
        let mut summary_request = request.clone();
        summary_request.out_dir = request.out_dir.join("summary-pass");
        let summary_output = dump_flow_phase(&summary_request, options, None, None, None)?;
        let solved_summary_output = crate::flow_summary::solve_flow_summaries(summary_output)?;
        let facts_output = dump_flow_phase(
            request,
            options,
            Some(&solved_summary_output.outputs.function_summaries),
            Some(&solved_summary_output.outputs.fact_owners),
            Some(&solved_summary_output.outputs.call_resolutions),
        )?;
        crate::flow_summary::solve_flow_summaries(facts_output)
    } else {
        let output = dump_flow_phase(request, options, None, None, None)?;
        crate::flow_summary::solve_flow_summaries(output)
    }
}

fn dump_flow_phase(
    request: &FlowFactDumpRequest,
    options: &FlowExecutionOptions,
    summary_db: Option<&Path>,
    fact_owner_map: Option<&Path>,
    call_resolution_db: Option<&Path>,
) -> Result<FlowFactDumpOutput, FlowFactError> {
    if let Some(shard_size) = options.shard_size {
        if shard_size == 0 {
            return Err(FlowFactError::InvalidExecutionOptions(
                "shard_size must be greater than zero".to_string(),
            ));
        }
        crate::flow_shards::dump_flow_facts_sharded(
            request,
            options,
            summary_db,
            fact_owner_map,
            call_resolution_db,
        )
    } else {
        dump_single_flow_facts(
            request,
            None,
            summary_db,
            fact_owner_map,
            call_resolution_db,
            options.analysis_world,
        )
    }
}

pub(crate) fn dump_single_flow_facts(
    request: &FlowFactDumpRequest,
    tu_identity_map: Option<&Path>,
    summary_db: Option<&Path>,
    fact_owner_map: Option<&Path>,
    call_resolution_db: Option<&Path>,
    analysis_world: FlowAnalysisWorld,
) -> Result<FlowFactDumpOutput, FlowFactError> {
    let project_root = normalize_path(&request.project_root);
    let compile_db_path = normalize_path(&request.compile_db_path);
    let out_dir = normalize_path(&request.out_dir);

    fs::create_dir_all(&out_dir).map_err(|source| FlowFactError::Io {
        path: out_dir.clone(),
        source,
    })?;

    let output = match request.tool_runner {
        FlowToolRunner::Native => {
            let tool_path = request
                .tool_path
                .as_ref()
                .map(normalize_path)
                .ok_or_else(|| {
                    FlowFactError::ToolUnavailable("missing native tool path".to_string())
                })?;
            if !tool_path.is_file() {
                return Err(FlowFactError::ToolUnavailable(format!(
                    "clang-flow-dump tool not found at {}",
                    tool_path.display()
                )));
            }

            let mut command = Command::new(&tool_path);
            command
                .arg("--project-root")
                .arg(&project_root)
                .arg("--compdb")
                .arg(&compile_db_path)
                .arg("--out")
                .arg(&out_dir);
            if let Some(path) = tu_identity_map {
                command.arg("--tu-identity-map").arg(path);
            }
            if let Some(path) = summary_db {
                command.arg("--summary-db").arg(path);
            }
            if let Some(path) = fact_owner_map {
                command.arg("--fact-owner-map").arg(path);
            }
            if let Some(path) = call_resolution_db {
                command.arg("--call-resolution-db").arg(path);
            }
            command.arg("--analysis-world").arg(match analysis_world {
                FlowAnalysisWorld::OpenWorld => "open_world",
                FlowAnalysisWorld::ClosedProgram => "closed_program",
            });
            command.output().map_err(|source| FlowFactError::Io {
                path: tool_path.clone(),
                source,
            })?
        }
        FlowToolRunner::Wsl => {
            let tool_path = request.wsl_tool_path.as_deref().ok_or_else(|| {
                FlowFactError::ToolUnavailable("missing WSL tool path".to_string())
            })?;
            let wsl_project_root = windows_to_wsl_path(&project_root)?;
            let wsl_compile_db_path = windows_to_wsl_path(&compile_db_path)?;
            let wsl_out_dir = windows_to_wsl_path(&out_dir)?;
            let mut command = Command::new("wsl");
            command
                .arg("--exec")
                .arg(tool_path)
                .arg("--project-root")
                .arg(wsl_project_root)
                .arg("--compdb")
                .arg(wsl_compile_db_path)
                .arg("--out")
                .arg(wsl_out_dir);
            if summary_db.is_none() {
                command.arg("--summary-only");
            }
            if let Some(path) = tu_identity_map {
                command
                    .arg("--tu-identity-map")
                    .arg(windows_to_wsl_path(path)?);
            }
            if let Some(path) = summary_db {
                command.arg("--summary-db").arg(windows_to_wsl_path(path)?);
            }
            if let Some(path) = fact_owner_map {
                command
                    .arg("--fact-owner-map")
                    .arg(windows_to_wsl_path(path)?);
            }
            if let Some(path) = call_resolution_db {
                command
                    .arg("--call-resolution-db")
                    .arg(windows_to_wsl_path(path)?);
            }
            command.arg("--analysis-world").arg(match analysis_world {
                FlowAnalysisWorld::OpenWorld => "open_world",
                FlowAnalysisWorld::ClosedProgram => "closed_program",
            });
            command.output().map_err(|source| FlowFactError::Io {
                path: PathBuf::from("wsl"),
                source,
            })?
        }
    };

    if !output.status.success() {
        if out_dir.join("flow_manifest.json").is_file() {
            let partial = load_flow_output(&out_dir)?;
            if partial.manifest.failed_translation_unit_count > 0 {
                return Ok(partial);
            }
        }
        return Err(FlowFactError::ToolFailed {
            status: output.status.code(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        });
    }

    load_flow_output(&out_dir)
}

pub(crate) fn load_flow_output(out_dir: &Path) -> Result<FlowFactDumpOutput, FlowFactError> {
    let manifest_path = out_dir.join("flow_manifest.json");
    let manifest_json = fs::read_to_string(&manifest_path).map_err(|source| FlowFactError::Io {
        path: manifest_path.clone(),
        source,
    })?;
    let manifest: FlowManifest =
        serde_json::from_str(&manifest_json).map_err(|source| FlowFactError::Json {
            path: manifest_path.clone(),
            source,
        })?;

    Ok(FlowFactDumpOutput {
        manifest,
        outputs: FlowOutputPaths::under(&out_dir),
    })
}

fn wsl_unc_path(path: &Path) -> Option<String> {
    let normalized = path.to_string_lossy().replace('\\', "/");
    let rest = normalized
        .strip_prefix("//wsl.localhost/")
        .or_else(|| normalized.strip_prefix("//wsl$/"))?;
    let (_, linux_path) = rest.split_once('/')?;
    Some(format!("/{}", linux_path.trim_start_matches('/')))
}

pub(crate) fn windows_to_wsl_path(path: &Path) -> Result<String, FlowFactError> {
    if let Some(path) = wsl_unc_path(path) {
        return Ok(path);
    }
    let path_for_wsl = path.to_string_lossy().replace('\\', "/");
    let output = Command::new("wsl")
        .arg("wslpath")
        .arg("-a")
        .arg(path_for_wsl)
        .output()
        .map_err(|source| FlowFactError::Io {
            path: PathBuf::from("wslpath"),
            source,
        })?;
    if !output.status.success() {
        return Err(FlowFactError::ToolFailed {
            status: output.status.code(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        });
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    stdout
        .lines()
        .map(str::trim)
        .find(|line| line.starts_with('/'))
        .map(str::to_string)
        .ok_or_else(|| {
            FlowFactError::ToolUnavailable(format!(
                "wslpath did not return a WSL path for {}",
                path.display()
            ))
        })
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FlowToolRunner {
    Native,
    Wsl,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FlowFactDumpOutput {
    pub manifest: FlowManifest,
    pub outputs: FlowOutputPaths,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FlowOutputPaths {
    pub manifest: PathBuf,
    pub functions: PathBuf,
    pub cfg_blocks: PathBuf,
    pub cfg_edges: PathBuf,
    pub cfg_elements: PathBuf,
    pub symbol_occurrences: PathBuf,
    pub var_accesses: PathBuf,
    pub call_facts: PathBuf,
    pub flow_edges: PathBuf,
    #[serde(default)]
    pub abstract_locations: PathBuf,
    #[serde(default)]
    pub function_summary_constraints: PathBuf,
    #[serde(default)]
    pub function_summaries: PathBuf,
    #[serde(default)]
    pub fact_owners: PathBuf,
    #[serde(default)]
    pub call_bindings: PathBuf,
    #[serde(default)]
    pub call_resolutions: PathBuf,
    #[serde(default)]
    pub method_hierarchy: PathBuf,
    pub diagnostics: PathBuf,
}

impl FlowOutputPaths {
    pub fn under(out_dir: &Path) -> Self {
        Self {
            manifest: out_dir.join("flow_manifest.json"),
            functions: out_dir.join("functions.jsonl"),
            cfg_blocks: out_dir.join("cfg_blocks.jsonl"),
            cfg_edges: out_dir.join("cfg_edges.jsonl"),
            cfg_elements: out_dir.join("cfg_elements.jsonl"),
            symbol_occurrences: out_dir.join("symbol_occurrences.jsonl"),
            var_accesses: out_dir.join("var_accesses.jsonl"),
            call_facts: out_dir.join("call_facts.jsonl"),
            flow_edges: out_dir.join("flow_edges.jsonl"),
            abstract_locations: out_dir.join("abstract_locations.jsonl"),
            function_summary_constraints: out_dir.join("function_summary_constraints.jsonl"),
            function_summaries: out_dir.join("function_summaries.jsonl"),
            fact_owners: out_dir.join("fact_owners.json"),
            call_bindings: out_dir.join("call_bindings.jsonl"),
            call_resolutions: out_dir.join("call_resolutions.jsonl"),
            method_hierarchy: out_dir.join("method_hierarchy.jsonl"),
            diagnostics: out_dir.join("diagnostics.jsonl"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FlowManifest {
    pub schema_version: u32,
    pub project_root: PathBuf,
    pub compile_db_path: PathBuf,
    pub out_dir: PathBuf,
    pub tool_path: Option<PathBuf>,
    pub collector: String,
    pub collector_version: Option<String>,
    #[serde(default)]
    pub analysis_world: FlowAnalysisWorld,
    pub translation_unit_count: usize,
    pub parsed_translation_unit_count: usize,
    pub failed_translation_unit_count: usize,
    pub function_count: usize,
    pub cfg_block_count: usize,
    pub cfg_edge_count: usize,
    pub cfg_element_count: usize,
    pub symbol_occurrence_count: usize,
    pub var_access_count: usize,
    pub call_fact_count: usize,
    pub flow_edge_count: usize,
    #[serde(default)]
    pub def_use_edge_count: usize,
    #[serde(default)]
    pub abstract_location_count: usize,
    #[serde(default)]
    pub function_summary_constraint_count: usize,
    #[serde(default)]
    pub function_summary_count: usize,
    #[serde(default)]
    pub call_binding_count: usize,
    #[serde(default)]
    pub call_resolution_count: usize,
    #[serde(default)]
    pub method_hierarchy_count: usize,
    pub diagnostic_count: usize,
    pub outputs: FlowOutputPaths,
    pub limitations: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FunctionFact {
    pub function_id: String,
    pub tu_id: usize,
    pub usr: Option<String>,
    pub qualified_name: Option<String>,
    pub display_name: Option<String>,
    pub path: PathBuf,
    pub relative_path: Option<PathBuf>,
    pub range: FlowRange,
    pub parameter_usrs: Vec<String>,
    pub collector: String,
    pub collection_status: FlowCollectionStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CfgBlockFact {
    pub block_id: String,
    pub function_id: String,
    pub tu_id: usize,
    pub label: String,
    pub path: PathBuf,
    pub relative_path: Option<PathBuf>,
    pub range: FlowRange,
    pub synthetic: bool,
    pub collector: String,
    pub collection_status: FlowCollectionStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CfgEdgeFact {
    pub edge_id: String,
    pub function_id: String,
    pub tu_id: usize,
    pub from_block_id: String,
    pub to_block_id: String,
    pub kind: String,
    pub synthetic: bool,
    pub collector: String,
    pub collection_status: FlowCollectionStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CfgElementFact {
    pub element_id: String,
    pub function_id: String,
    pub block_id: String,
    pub tu_id: usize,
    pub statement_kind: String,
    pub path: PathBuf,
    pub relative_path: Option<PathBuf>,
    pub range: FlowRange,
    pub collector: String,
    pub collection_status: FlowCollectionStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SymbolOccurrenceFact {
    pub occurrence_id: String,
    pub tu_id: usize,
    pub role: SymbolOccurrenceRole,
    pub target_usr: Option<String>,
    pub target_name: Option<String>,
    pub access_path: Option<String>,
    pub enclosing_function_id: Option<String>,
    pub path: PathBuf,
    pub relative_path: Option<PathBuf>,
    pub range: FlowRange,
    pub confidence: FlowConfidence,
    pub cfg_block_id: Option<String>,
    pub cfg_element_id: Option<String>,
    pub collector: String,
    pub collection_status: FlowCollectionStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VarAccessFact {
    pub access_id: String,
    pub occurrence_id: String,
    pub tu_id: usize,
    pub access_kind: VarAccessKind,
    pub target_usr: Option<String>,
    pub target_name: Option<String>,
    pub access_path: Option<String>,
    pub enclosing_function_id: Option<String>,
    pub path: PathBuf,
    pub relative_path: Option<PathBuf>,
    pub range: FlowRange,
    pub confidence: FlowConfidence,
    pub cfg_block_id: Option<String>,
    pub cfg_element_id: Option<String>,
    pub collector: String,
    pub collection_status: FlowCollectionStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CallFact {
    pub call_id: String,
    pub tu_id: usize,
    pub callee_usr: Option<String>,
    pub callee_name: Option<String>,
    #[serde(default)]
    pub dispatch_kind: CallDispatchKind,
    #[serde(default)]
    pub candidate_callee_usrs: Vec<String>,
    #[serde(default)]
    pub target_set_complete: bool,
    #[serde(default)]
    pub resolution_reasons: Vec<String>,
    pub enclosing_function_id: Option<String>,
    pub argument_occurrence_ids: Vec<String>,
    #[serde(default)]
    pub argument_occurrence_groups: Vec<Vec<String>>,
    #[serde(default)]
    pub receiver_occurrence_ids: Vec<String>,
    #[serde(default)]
    pub result_occurrence_id: Option<String>,
    pub path: PathBuf,
    pub relative_path: Option<PathBuf>,
    pub range: FlowRange,
    pub confidence: FlowConfidence,
    pub cfg_block_id: Option<String>,
    pub cfg_element_id: Option<String>,
    pub collector: String,
    pub collection_status: FlowCollectionStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FlowEdgeFact {
    pub edge_id: String,
    pub tu_id: usize,
    pub kind: FlowEdgeKind,
    pub from_occurrence_id: String,
    pub to_occurrence_id: String,
    pub evidence_path: PathBuf,
    pub evidence_relative_path: Option<PathBuf>,
    pub evidence_range: FlowRange,
    pub confidence: FlowConfidence,
    #[serde(default)]
    pub call_id: Option<String>,
    #[serde(default)]
    pub summary_id: Option<String>,
    pub cfg_block_id: Option<String>,
    pub cfg_element_id: Option<String>,
    pub collector: String,
    pub collection_status: FlowCollectionStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AbstractLocationFact {
    pub location_id: String,
    pub location_key: String,
    pub kind: String,
    pub tu_id: usize,
    pub enclosing_function_id: String,
    pub path: PathBuf,
    pub relative_path: Option<PathBuf>,
    pub range: FlowRange,
    pub confidence: FlowConfidence,
    pub unknown_reason: Option<String>,
    pub collector: String,
    pub collection_status: FlowCollectionStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FlowDiagnosticFact {
    pub tu_id: Option<usize>,
    pub severity: FlowDiagnosticSeverity,
    pub category: Option<String>,
    pub message: String,
    pub path: Option<PathBuf>,
    pub relative_path: Option<PathBuf>,
    pub range: Option<FlowRange>,
    pub collector: String,
    pub collection_status: FlowCollectionStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CallWriteEffectFact {
    pub location: String,
    pub dependencies: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CallBindingFact {
    pub binding_id: String,
    pub call_id: String,
    pub tu_id: usize,
    pub callee_usr: Option<String>,
    pub summary_id: Option<String>,
    #[serde(default)]
    pub dispatch_kind: CallDispatchKind,
    #[serde(default)]
    pub candidate_callee_usrs: Vec<String>,
    #[serde(default)]
    pub target_set_complete: bool,
    #[serde(default)]
    pub resolution_reasons: Vec<String>,
    #[serde(default)]
    pub summary_ids: Vec<String>,
    pub argument_occurrence_groups: Vec<Vec<String>>,
    #[serde(default)]
    pub receiver_occurrence_ids: Vec<String>,
    pub return_dependencies: Vec<String>,
    #[serde(default)]
    pub return_points_to: Vec<String>,
    #[serde(default)]
    pub return_points_to_unknown: bool,
    pub write_effects: Vec<CallWriteEffectFact>,
    pub result_occurrence_ids: Vec<String>,
    pub instantiated_edge_ids: Vec<String>,
    pub path: PathBuf,
    pub relative_path: Option<PathBuf>,
    pub range: FlowRange,
    pub confidence: FlowConfidence,
    pub fallback_reason: Option<String>,
    pub cfg_block_id: Option<String>,
    pub cfg_element_id: Option<String>,
    pub collector: String,
    pub collection_status: FlowCollectionStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CallResolutionFact {
    pub call_id: String,
    pub dispatch_kind: CallDispatchKind,
    pub candidate_callee_usrs: Vec<String>,
    pub target_set_complete: bool,
    pub resolution_reasons: Vec<String>,
    pub return_dependencies: Vec<String>,
    pub return_points_to: Vec<String>,
    pub return_points_to_unknown: bool,
    pub summary_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MethodHierarchyFact {
    pub method_usr: String,
    pub record_usr: String,
    pub overridden_method_usrs: Vec<String>,
    pub is_virtual: bool,
    pub is_pure: bool,
    pub is_final: bool,
    pub has_body: bool,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CallDispatchKind {
    Direct,
    FunctionPointer,
    Virtual,
    QualifiedMember,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum SymbolOccurrenceRole {
    Read,
    Write,
    ReadWrite,
    AddressTaken,
    Call,
    Return,
    Unknown,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum VarAccessKind {
    Read,
    Write,
    ReadWrite,
    FieldRead,
    FieldWrite,
    AddressTaken,
    Unknown,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum FlowEdgeKind {
    Initializer,
    Assignment,
    CallArgument,
    ReturnValue,
    FieldAccess,
    ConservativeEscape,
    DefUse,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum FlowConfidence {
    CompilerAst,
    SyntacticIntraProcedural,
    LocalAlias,
    SyntheticCfg,
    ConservativeUnknown,
    CfgReachingDefinition,
    InterproceduralSummary,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FlowCollectionStatus {
    Collected,
    Failed,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FlowDiagnosticSeverity {
    Info,
    Warning,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FlowRange {
    pub start: FlowPosition,
    pub end: FlowPosition,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FlowPosition {
    pub line: u32,
    pub column: u32,
    pub offset: u32,
}

#[derive(Debug)]
pub enum FlowFactError {
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    Json {
        path: PathBuf,
        source: serde_json::Error,
    },
    CompileDb(CompileDbError),
    InvalidExecutionOptions(String),
    ToolUnavailable(String),
    ToolFailed {
        status: Option<i32>,
        stdout: String,
        stderr: String,
    },
}

impl fmt::Display for FlowFactError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FlowFactError::Io { path, source } => {
                write!(f, "flow fact I/O error at {}: {}", path.display(), source)
            }
            FlowFactError::Json { path, source } => {
                write!(f, "flow fact JSON error at {}: {}", path.display(), source)
            }
            FlowFactError::CompileDb(source) => write!(f, "{}", source),
            FlowFactError::InvalidExecutionOptions(message) => f.write_str(message),
            FlowFactError::ToolUnavailable(message) => f.write_str(message),
            FlowFactError::ToolFailed {
                status,
                stdout,
                stderr,
            } => write!(
                f,
                "clang-flow-dump failed with status {:?}\nstdout:\n{}\nstderr:\n{}",
                status, stdout, stderr
            ),
        }
    }
}

impl Error for FlowFactError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            FlowFactError::Io { source, .. } => Some(source),
            FlowFactError::Json { source, .. } => Some(source),
            FlowFactError::CompileDb(source) => Some(source),
            FlowFactError::InvalidExecutionOptions(_)
            | FlowFactError::ToolUnavailable(_)
            | FlowFactError::ToolFailed { .. } => None,
        }
    }
}

impl From<CompileDbError> for FlowFactError {
    fn from(source: CompileDbError) -> Self {
        Self::CompileDb(source)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flow_output_paths_match_contract() {
        let root = PathBuf::from(r"C:\out");
        let paths = FlowOutputPaths::under(&root);

        assert_eq!(paths.manifest, root.join("flow_manifest.json"));
        assert_eq!(paths.functions, root.join("functions.jsonl"));
        assert_eq!(paths.cfg_blocks, root.join("cfg_blocks.jsonl"));
        assert_eq!(paths.cfg_edges, root.join("cfg_edges.jsonl"));
        assert_eq!(paths.cfg_elements, root.join("cfg_elements.jsonl"));
        assert_eq!(
            paths.symbol_occurrences,
            root.join("symbol_occurrences.jsonl")
        );
        assert_eq!(paths.var_accesses, root.join("var_accesses.jsonl"));
        assert_eq!(paths.call_facts, root.join("call_facts.jsonl"));
        assert_eq!(paths.flow_edges, root.join("flow_edges.jsonl"));
        assert_eq!(
            paths.abstract_locations,
            root.join("abstract_locations.jsonl")
        );
        assert_eq!(
            paths.function_summary_constraints,
            root.join("function_summary_constraints.jsonl")
        );
        assert_eq!(
            paths.function_summaries,
            root.join("function_summaries.jsonl")
        );
        assert_eq!(paths.fact_owners, root.join("fact_owners.json"));
        assert_eq!(paths.call_bindings, root.join("call_bindings.jsonl"));
        assert_eq!(paths.diagnostics, root.join("diagnostics.jsonl"));
    }

    #[test]
    fn wsl_unc_paths_map_without_invoking_wslpath() {
        assert_eq!(
            wsl_unc_path(Path::new(r"\\wsl.localhost\Ubuntu\home\user\chromium\src")),
            Some("/home/user/chromium/src".to_string())
        );
        assert_eq!(
            wsl_unc_path(Path::new(r"\\wsl$\Ubuntu\home\user\project")),
            Some("/home/user/project".to_string())
        );
        assert_eq!(wsl_unc_path(Path::new(r"C:\repo")), None);
    }

    #[test]
    fn missing_tool_is_explicit_error() {
        let request = FlowFactDumpRequest {
            project_root: PathBuf::from(r"C:\repo"),
            compile_db_path: PathBuf::from(r"C:\repo\compile_commands.json"),
            out_dir: std::env::temp_dir().join("compiler-graph-lab-missing-flow-tool"),
            tool_runner: FlowToolRunner::Native,
            tool_path: Some(PathBuf::from(r"C:\definitely-missing\clang-flow-dump.exe")),
            wsl_tool_path: None,
        };

        let error = dump_flow_facts(&request).unwrap_err();

        assert!(matches!(error, FlowFactError::ToolUnavailable(_)));
    }
}
