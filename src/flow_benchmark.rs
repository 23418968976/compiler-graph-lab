use crate::flow_facts::{
    dump_flow_facts_with_options, windows_to_wsl_path, CallDispatchKind, CallFact, CfgBlockFact,
    CfgEdgeFact, CfgElementFact, FlowAnalysisWorld, FlowCollectionStatus, FlowConfidence,
    FlowEdgeFact, FlowEdgeKind, FlowExecutionOptions, FlowFactDumpOutput, FlowFactDumpRequest,
    FlowManifest, FlowToolRunner, FunctionFact, SymbolOccurrenceFact, SymbolOccurrenceRole,
    FLOW_SCHEMA_VERSION,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::error::Error;
use std::fmt;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Component, Path, PathBuf};
use std::time::Instant;

pub const FLOW_BENCHMARK_SCHEMA_VERSION: u32 = 2;
pub const TRUE_CFG_COLLECTOR: &str = "clang_tooling_true_cfg_v1";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FlowBenchmarkSuite {
    pub schema_version: u32,
    pub suite_id: String,
    pub suite_version: String,
    pub required_clang_major: u32,
    #[serde(default)]
    pub analysis_world: FlowAnalysisWorld,
    pub cases: Vec<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FlowBenchmarkCase {
    pub schema_version: u32,
    pub id: String,
    pub title: String,
    pub category: String,
    pub tier: BenchmarkTier,
    pub language: BenchmarkLanguage,
    pub standard: String,
    #[serde(default)]
    pub analysis_world: Option<FlowAnalysisWorld>,
    pub sources: Vec<PathBuf>,
    #[serde(default)]
    pub compile_args: Vec<String>,
    pub scope: BenchmarkScope,
    pub anchors: Vec<BenchmarkAnchor>,
    pub edges: Vec<BenchmarkOracleEdge>,
    #[serde(default)]
    pub summaries: Vec<BenchmarkSummaryOracle>,
    #[serde(default)]
    pub calls: Vec<BenchmarkCallOracle>,
    #[serde(default)]
    pub cfg: Option<BenchmarkCfgOracle>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum BenchmarkTier {
    Core,
    Challenge,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BenchmarkLanguage {
    C,
    Cxx,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BenchmarkScope {
    pub source_files: Vec<PathBuf>,
    pub edge_kinds: Vec<FlowEdgeKind>,
    pub confidences: Vec<FlowConfidence>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BenchmarkAnchor {
    pub id: String,
    #[serde(default)]
    pub marker: Option<String>,
    pub file: PathBuf,
    pub target_name: String,
    pub role: SymbolOccurrenceRole,
    #[serde(default)]
    pub access_path: Option<String>,
    #[serde(default)]
    pub confidence: Option<FlowConfidence>,
    #[serde(default)]
    pub enclosing_function: Option<String>,
    #[serde(default)]
    pub statement_kind: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum OracleExpectation {
    Required,
    Allowed,
    Forbidden,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BenchmarkOracleEdge {
    pub id: String,
    pub expect: OracleExpectation,
    pub kind: FlowEdgeKind,
    pub confidence: FlowConfidence,
    pub from: String,
    pub to: String,
    #[serde(default)]
    pub rationale: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BenchmarkCallOracle {
    pub id: String,
    pub enclosing_function: String,
    pub dispatch_kind: CallDispatchKind,
    pub candidate_functions: Vec<String>,
    pub target_set_complete: bool,
    #[serde(default)]
    pub receiver_present: Option<bool>,
    #[serde(default)]
    pub result_present: Option<bool>,
    #[serde(default)]
    pub fallback_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BenchmarkSummaryOracle {
    pub id: String,
    pub function: String,
    pub source_file: PathBuf,
    #[serde(default)]
    pub parameter_count: Option<usize>,
    #[serde(default)]
    pub return_dependencies: Vec<String>,
    #[serde(default)]
    pub return_points_to: Option<Vec<String>>,
    #[serde(default)]
    pub return_points_to_unknown: Option<bool>,
    #[serde(default)]
    pub write_effects: Vec<BenchmarkWriteEffect>,
    #[serde(default)]
    pub unknown: Option<bool>,
    #[serde(default)]
    pub recursive: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
pub struct BenchmarkWriteEffect {
    pub location: String,
    pub dependencies: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BenchmarkCfgOracle {
    #[serde(default)]
    pub required_statement_kinds: Vec<String>,
    #[serde(default)]
    pub minimum_block_count: Option<usize>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct FlowBenchmarkValidation {
    pub suite_id: String,
    pub suite_version: String,
    pub case_count: usize,
    pub category_counts: BTreeMap<String, usize>,
    pub tier_counts: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowBenchmarkRequest {
    pub suite_path: PathBuf,
    pub out_dir: PathBuf,
    pub tool_runner: FlowToolRunner,
    pub tool_path: Option<PathBuf>,
    pub wsl_tool_path: Option<String>,
    pub c_compiler: Option<String>,
    pub cxx_compiler: Option<String>,
    pub case_ids: Vec<String>,
    pub execution: FlowExecutionOptions,
}

#[derive(Debug, Clone, Serialize)]
pub struct FlowBenchmarkOutput {
    pub report: FlowBenchmarkReport,
    pub report_json: PathBuf,
    pub report_markdown: PathBuf,
    pub case_results_jsonl: PathBuf,
    pub mismatches_jsonl: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlowBenchmarkReport {
    pub schema_version: u32,
    pub suite_id: String,
    pub suite_version: String,
    pub required_clang_major: u32,
    pub case_count: usize,
    pub scorable_case_count: usize,
    pub strict_passed_case_count: usize,
    pub adjusted_passed_case_count: usize,
    pub metrics_complete: bool,
    pub strict: ScoreMetrics,
    pub adjusted: ScoreMetrics,
    pub strict_case_pass_rate: Option<f64>,
    pub adjusted_case_pass_rate: Option<f64>,
    pub summary_check_pass_rate: Option<f64>,
    pub call_check_pass_rate: Option<f64>,
    pub by_category: BTreeMap<String, AggregateMetrics>,
    pub by_tier: BTreeMap<String, AggregateMetrics>,
    pub by_edge_kind: BTreeMap<String, AggregateMetrics>,
    pub by_confidence: BTreeMap<String, AggregateMetrics>,
    pub elapsed_ms: u128,
    pub peak_memory_bytes: Option<u64>,
    pub case_results: Vec<CaseBenchmarkResult>,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScoreCounts {
    pub true_positive: usize,
    pub false_positive: usize,
    pub false_negative: usize,
}

impl ScoreCounts {
    fn add(&mut self, other: Self) {
        self.true_positive += other.true_positive;
        self.false_positive += other.false_positive;
        self.false_negative += other.false_negative;
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ScoreMetrics {
    pub counts: ScoreCounts,
    pub precision: Option<f64>,
    pub recall: Option<f64>,
    pub f1: Option<f64>,
    pub edge_jaccard: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AggregateMetrics {
    pub case_count: usize,
    pub scorable_case_count: usize,
    pub strict_passed_case_count: usize,
    pub adjusted_passed_case_count: usize,
    pub strict: ScoreMetrics,
    pub adjusted: ScoreMetrics,
    pub strict_macro_f1: Option<f64>,
    pub adjusted_macro_f1: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaseBenchmarkResult {
    pub case_id: String,
    pub title: String,
    pub category: String,
    pub tier: BenchmarkTier,
    pub scorable: bool,
    pub strict_pass: bool,
    pub adjusted_pass: bool,
    pub strict: ScoreMetrics,
    pub adjusted: ScoreMetrics,
    pub dimensions: BTreeMap<String, DualScoreMetrics>,
    pub summary_checks: Vec<SummaryCheckResult>,
    pub call_checks: Vec<SummaryCheckResult>,
    pub cfg_checks: Vec<CheckResult>,
    pub integrity_errors: Vec<String>,
    pub mismatches: Vec<BenchmarkMismatch>,
    pub elapsed_ms: u128,
    pub flow_manifest: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DualScoreMetrics {
    pub strict: ScoreMetrics,
    pub adjusted: ScoreMetrics,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SummaryCheckResult {
    pub oracle_id: String,
    pub passed: bool,
    pub issues: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckResult {
    pub name: String,
    pub passed: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchmarkMismatch {
    pub case_id: String,
    pub mismatch_kind: String,
    pub oracle_id: Option<String>,
    pub edge_id: Option<String>,
    pub detail: String,
}

#[derive(Debug)]
pub enum FlowBenchmarkError {
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    Json {
        path: PathBuf,
        source: serde_json::Error,
    },
    InvalidSuite(String),
    Flow(crate::flow_facts::FlowFactError),
}

impl fmt::Display for FlowBenchmarkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, source } => write!(f, "I/O error for {}: {}", path.display(), source),
            Self::Json { path, source } => {
                write!(f, "JSON error for {}: {}", path.display(), source)
            }
            Self::InvalidSuite(message) => write!(f, "invalid flow benchmark suite: {message}"),
            Self::Flow(source) => write!(f, "{source}"),
        }
    }
}

impl Error for FlowBenchmarkError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Json { source, .. } => Some(source),
            Self::Flow(source) => Some(source),
            Self::InvalidSuite(_) => None,
        }
    }
}

impl From<crate::flow_facts::FlowFactError> for FlowBenchmarkError {
    fn from(source: crate::flow_facts::FlowFactError) -> Self {
        Self::Flow(source)
    }
}

#[derive(Debug, Clone)]
struct LoadedSuite {
    suite: FlowBenchmarkSuite,
    cases: Vec<LoadedCase>,
}

#[derive(Debug, Clone)]
struct LoadedCase {
    root: PathBuf,
    case: FlowBenchmarkCase,
    anchor_offsets: BTreeMap<String, u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct EdgeKey {
    kind: String,
    confidence: String,
    from_occurrence_id: String,
    to_occurrence_id: String,
}

#[derive(Debug, Clone, Deserialize)]
struct FunctionSummaryRow {
    summary_id: String,
    function_usr: Option<String>,
    parameter_count: usize,
    return_dependencies: BTreeSet<String>,
    #[serde(default)]
    return_points_to: BTreeSet<String>,
    #[serde(default)]
    return_points_to_unknown: bool,
    write_effects: Vec<SummaryWriteEffectRow>,
    unknown: bool,
    unknown_reasons: BTreeSet<String>,
    recursive: bool,
}

#[derive(Debug, Clone, Deserialize)]
struct SummaryWriteEffectRow {
    location: String,
    dependencies: BTreeSet<String>,
}

pub fn validate_flow_benchmark_suite(
    suite_path: &Path,
) -> Result<FlowBenchmarkValidation, FlowBenchmarkError> {
    let loaded = load_suite(suite_path)?;
    Ok(validation_summary(&loaded))
}

pub fn run_flow_benchmark(
    request: &FlowBenchmarkRequest,
) -> Result<FlowBenchmarkOutput, FlowBenchmarkError> {
    let started = Instant::now();
    let loaded = load_suite(&request.suite_path)?;
    fs::create_dir_all(&request.out_dir).map_err(|source| FlowBenchmarkError::Io {
        path: request.out_dir.clone(),
        source,
    })?;

    let selected = select_cases(&loaded, &request.case_ids)?;
    let mut results = Vec::with_capacity(selected.len());
    for case in selected {
        results.push(run_case(request, &loaded.suite, case));
    }

    let report = build_report(&loaded.suite, results, started.elapsed().as_millis());
    write_report(&request.out_dir, report)
}

pub fn score_flow_benchmark_case(
    case_path: &Path,
    flow_out_dir: &Path,
    required_clang_major: u32,
) -> Result<CaseBenchmarkResult, FlowBenchmarkError> {
    let case = load_case(case_path)?;
    let output = crate::flow_facts::load_flow_output(flow_out_dir)?;
    score_case(&case, &output, required_clang_major, 0)
}

fn load_suite(path: &Path) -> Result<LoadedSuite, FlowBenchmarkError> {
    let suite: FlowBenchmarkSuite = read_json(path)?;
    if suite.schema_version != FLOW_BENCHMARK_SCHEMA_VERSION {
        return Err(FlowBenchmarkError::InvalidSuite(format!(
            "suite schema version {} is not supported",
            suite.schema_version
        )));
    }
    if suite.suite_id.trim().is_empty() || suite.suite_version.trim().is_empty() {
        return Err(FlowBenchmarkError::InvalidSuite(
            "suite_id and suite_version must not be empty".to_string(),
        ));
    }
    if suite.required_clang_major == 0 {
        return Err(FlowBenchmarkError::InvalidSuite(
            "required_clang_major must be greater than zero".to_string(),
        ));
    }
    if suite.cases.is_empty() {
        return Err(FlowBenchmarkError::InvalidSuite(
            "suite must contain at least one case".to_string(),
        ));
    }

    let root = path.parent().map(Path::to_path_buf).ok_or_else(|| {
        FlowBenchmarkError::InvalidSuite("suite path has no parent directory".to_string())
    })?;
    let mut cases = Vec::with_capacity(suite.cases.len());
    let mut ids = HashSet::new();
    for relative in &suite.cases {
        validate_relative_path(relative, "suite case path")?;
        let case_path = root.join(relative);
        let loaded = load_case(&case_path)?;
        if !ids.insert(loaded.case.id.clone()) {
            return Err(FlowBenchmarkError::InvalidSuite(format!(
                "duplicate case id {}",
                loaded.case.id
            )));
        }
        cases.push(loaded);
    }

    Ok(LoadedSuite { suite, cases })
}

fn load_case(path: &Path) -> Result<LoadedCase, FlowBenchmarkError> {
    let case: FlowBenchmarkCase = read_json(path)?;
    if case.schema_version != FLOW_BENCHMARK_SCHEMA_VERSION {
        return Err(FlowBenchmarkError::InvalidSuite(format!(
            "{} has unsupported schema version {}",
            path.display(),
            case.schema_version
        )));
    }
    if case.id.trim().is_empty() || case.title.trim().is_empty() || case.category.trim().is_empty()
    {
        return Err(FlowBenchmarkError::InvalidSuite(format!(
            "{} has an empty id, title, or category",
            path.display()
        )));
    }
    if case.sources.is_empty() {
        return Err(FlowBenchmarkError::InvalidSuite(format!(
            "case {} has no sources",
            case.id
        )));
    }
    if case.scope.source_files.is_empty()
        || (!case.edges.is_empty()
            && (case.scope.edge_kinds.is_empty() || case.scope.confidences.is_empty()))
    {
        return Err(FlowBenchmarkError::InvalidSuite(format!(
            "case {} must have source scope and every edge oracle requires non-empty kind/confidence scope",
            case.id
        )));
    }
    if case.edges.is_empty() && case.summaries.is_empty() && case.cfg.is_none() {
        return Err(FlowBenchmarkError::InvalidSuite(format!(
            "case {} has no oracle",
            case.id
        )));
    }

    let root = path.parent().map(Path::to_path_buf).ok_or_else(|| {
        FlowBenchmarkError::InvalidSuite(format!("{} has no parent directory", path.display()))
    })?;
    let source_set = case
        .sources
        .iter()
        .map(|source| {
            validate_relative_path(source, "case source")?;
            if !root.join(source).is_file() {
                return Err(FlowBenchmarkError::InvalidSuite(format!(
                    "case {} source does not exist: {}",
                    case.id,
                    root.join(source).display()
                )));
            }
            Ok(path_key(source))
        })
        .collect::<Result<BTreeSet<_>, _>>()?;
    for source in &case.scope.source_files {
        validate_relative_path(source, "scope source")?;
        if !source_set.contains(&path_key(source)) {
            return Err(FlowBenchmarkError::InvalidSuite(format!(
                "case {} scope source is not declared in sources: {}",
                case.id,
                source.display()
            )));
        }
    }

    let scope_kinds = case
        .scope
        .edge_kinds
        .iter()
        .copied()
        .collect::<BTreeSet<_>>();
    let scope_confidences = case
        .scope
        .confidences
        .iter()
        .copied()
        .collect::<BTreeSet<_>>();
    let mut anchor_ids = HashSet::new();
    let mut anchor_offsets = BTreeMap::new();
    for anchor in &case.anchors {
        if !anchor_ids.insert(anchor.id.clone()) {
            return Err(FlowBenchmarkError::InvalidSuite(format!(
                "case {} has duplicate anchor {}",
                case.id, anchor.id
            )));
        }
        validate_relative_path(&anchor.file, "anchor file")?;
        if !source_set.contains(&path_key(&anchor.file)) {
            return Err(FlowBenchmarkError::InvalidSuite(format!(
                "case {} anchor {} references an undeclared source",
                case.id, anchor.id
            )));
        }
        let source_path = root.join(&anchor.file);
        let bytes = fs::read(&source_path).map_err(|source| FlowBenchmarkError::Io {
            path: source_path.clone(),
            source,
        })?;
        let marker_id = anchor.marker.as_deref().unwrap_or(&anchor.id);
        let marker = format!("/*@flow:{marker_id}*/");
        let positions = find_all(&bytes, marker.as_bytes());
        if positions.len() != 1 {
            return Err(FlowBenchmarkError::InvalidSuite(format!(
                "case {} anchor {} marker must occur exactly once, found {}",
                case.id,
                anchor.id,
                positions.len()
            )));
        }
        let mut offset = positions[0] + marker.len();
        while offset < bytes.len() && bytes[offset].is_ascii_whitespace() {
            offset += 1;
        }
        anchor_offsets.insert(anchor.id.clone(), offset as u32);
    }

    let mut edge_ids = HashSet::new();
    let mut oracle_keys =
        HashMap::<(FlowEdgeKind, FlowConfidence, String, String), OracleExpectation>::new();
    for edge in &case.edges {
        if !edge_ids.insert(edge.id.clone()) {
            return Err(FlowBenchmarkError::InvalidSuite(format!(
                "case {} has duplicate edge oracle id {}",
                case.id, edge.id
            )));
        }
        if !anchor_ids.contains(&edge.from) || !anchor_ids.contains(&edge.to) {
            return Err(FlowBenchmarkError::InvalidSuite(format!(
                "case {} edge {} references a missing anchor",
                case.id, edge.id
            )));
        }
        if !scope_kinds.contains(&edge.kind) || !scope_confidences.contains(&edge.confidence) {
            return Err(FlowBenchmarkError::InvalidSuite(format!(
                "case {} edge {} lies outside its scoring scope",
                case.id, edge.id
            )));
        }
        if edge.expect != OracleExpectation::Required
            && edge.rationale.as_deref().is_none_or(str::is_empty)
        {
            return Err(FlowBenchmarkError::InvalidSuite(format!(
                "case {} edge {} requires a rationale",
                case.id, edge.id
            )));
        }
        let key = (
            edge.kind,
            edge.confidence,
            edge.from.clone(),
            edge.to.clone(),
        );
        if let Some(existing) = oracle_keys.insert(key, edge.expect) {
            return Err(FlowBenchmarkError::InvalidSuite(format!(
                "case {} has conflicting {:?} and {:?} expectations for edge {}",
                case.id, existing, edge.expect, edge.id
            )));
        }
    }

    Ok(LoadedCase {
        root,
        case,
        anchor_offsets,
    })
}

fn validation_summary(loaded: &LoadedSuite) -> FlowBenchmarkValidation {
    let mut category_counts = BTreeMap::new();
    let mut tier_counts = BTreeMap::new();
    for case in &loaded.cases {
        *category_counts
            .entry(case.case.category.clone())
            .or_insert(0) += 1;
        *tier_counts
            .entry(tier_name(case.case.tier).to_string())
            .or_insert(0) += 1;
    }
    FlowBenchmarkValidation {
        suite_id: loaded.suite.suite_id.clone(),
        suite_version: loaded.suite.suite_version.clone(),
        case_count: loaded.cases.len(),
        category_counts,
        tier_counts,
    }
}

fn select_cases<'a>(
    loaded: &'a LoadedSuite,
    requested: &[String],
) -> Result<Vec<&'a LoadedCase>, FlowBenchmarkError> {
    if requested.is_empty() {
        return Ok(loaded.cases.iter().collect());
    }
    let requested = requested.iter().cloned().collect::<BTreeSet<_>>();
    let selected = loaded
        .cases
        .iter()
        .filter(|case| requested.contains(&case.case.id))
        .collect::<Vec<_>>();
    let selected_ids = selected
        .iter()
        .map(|case| case.case.id.as_str())
        .collect::<BTreeSet<_>>();
    let missing = requested
        .iter()
        .filter(|id| !selected_ids.contains(id.as_str()))
        .cloned()
        .collect::<Vec<_>>();
    if !missing.is_empty() {
        return Err(FlowBenchmarkError::InvalidSuite(format!(
            "requested benchmark cases do not exist: {}",
            missing.join(", ")
        )));
    }
    Ok(selected)
}

fn run_case(
    request: &FlowBenchmarkRequest,
    suite: &FlowBenchmarkSuite,
    case: &LoadedCase,
) -> CaseBenchmarkResult {
    let started = Instant::now();
    let case_out = request.out_dir.join("cases").join(&case.case.id);
    let flow_out = case_out.join("flow");
    let compile_db = case_out.join("compile_commands.json");
    let result = (|| -> Result<CaseBenchmarkResult, FlowBenchmarkError> {
        fs::create_dir_all(&case_out).map_err(|source| FlowBenchmarkError::Io {
            path: case_out.clone(),
            source,
        })?;
        write_compile_database(request, case, &compile_db)?;
        let mut execution = request.execution;
        execution.analysis_world = case.case.analysis_world.unwrap_or(suite.analysis_world);
        let output = dump_flow_facts_with_options(
            &FlowFactDumpRequest {
                project_root: case.root.clone(),
                compile_db_path: compile_db,
                out_dir: flow_out,
                tool_runner: request.tool_runner,
                tool_path: request.tool_path.clone(),
                wsl_tool_path: request.wsl_tool_path.clone(),
            },
            &execution,
        )?;
        score_case(
            case,
            &output,
            suite.required_clang_major,
            started.elapsed().as_millis(),
        )
    })();

    match result {
        Ok(result) => result,
        Err(error) => unscorable_case(case, error.to_string(), started.elapsed().as_millis()),
    }
}

fn write_compile_database(
    request: &FlowBenchmarkRequest,
    case: &LoadedCase,
    path: &Path,
) -> Result<(), FlowBenchmarkError> {
    let directory = if request.tool_runner == FlowToolRunner::Wsl {
        windows_to_wsl_path(&case.root)?
    } else {
        case.root.to_string_lossy().into_owned()
    };
    let compiler = match case.case.language {
        BenchmarkLanguage::C => request.c_compiler.as_deref().unwrap_or_else(|| {
            if request.tool_runner == FlowToolRunner::Wsl {
                "clang-15"
            } else {
                "clang"
            }
        }),
        BenchmarkLanguage::Cxx => request.cxx_compiler.as_deref().unwrap_or_else(|| {
            if request.tool_runner == FlowToolRunner::Wsl {
                "clang++-15"
            } else {
                "clang++"
            }
        }),
    };

    let mut entries = Vec::with_capacity(case.case.sources.len());
    for source in &case.case.sources {
        let absolute = case.root.join(source);
        let source_path = if request.tool_runner == FlowToolRunner::Wsl {
            windows_to_wsl_path(&absolute)?
        } else {
            absolute.to_string_lossy().into_owned()
        };
        let mut arguments = vec![compiler.to_string(), format!("-std={}", case.case.standard)];
        arguments.extend(case.case.compile_args.iter().cloned());
        arguments.push("-c".to_string());
        arguments.push(source_path.clone());
        entries.push(serde_json::json!({
            "directory": directory,
            "file": source_path,
            "arguments": arguments
        }));
    }
    write_json_pretty(path, &entries)
}

fn score_case(
    case: &LoadedCase,
    output: &FlowFactDumpOutput,
    required_clang_major: u32,
    elapsed_ms: u128,
) -> Result<CaseBenchmarkResult, FlowBenchmarkError> {
    let functions = read_jsonl::<FunctionFact>(&output.outputs.functions)?;
    let blocks = read_jsonl::<CfgBlockFact>(&output.outputs.cfg_blocks)?;
    let cfg_edges = read_jsonl::<CfgEdgeFact>(&output.outputs.cfg_edges)?;
    let elements = read_jsonl::<CfgElementFact>(&output.outputs.cfg_elements)?;
    let occurrences = read_jsonl::<SymbolOccurrenceFact>(&output.outputs.symbol_occurrences)?;
    let flow_edges = read_jsonl::<FlowEdgeFact>(&output.outputs.flow_edges)?;
    let call_facts = read_jsonl::<CallFact>(&output.outputs.call_facts)?;
    let summaries = read_jsonl::<FunctionSummaryRow>(&output.outputs.function_summaries)?;
    let call_bindings = read_jsonl::<Value>(&output.outputs.call_bindings)?;
    let diagnostics = read_jsonl::<Value>(&output.outputs.diagnostics)?;

    let integrity_errors = validate_flow_integrity(
        &output.manifest,
        required_clang_major,
        &functions,
        &blocks,
        &cfg_edges,
        &elements,
        &occurrences,
        &flow_edges,
        &call_facts,
        &summaries,
        &call_bindings,
        &diagnostics,
    );
    if !integrity_errors.is_empty() {
        return Ok(unscorable_case(
            case,
            integrity_errors.join("; "),
            elapsed_ms,
        ));
    }

    let function_names = functions
        .iter()
        .map(|function| {
            (
                function.function_id.clone(),
                function.qualified_name.clone().unwrap_or_default(),
            )
        })
        .collect::<HashMap<_, _>>();
    let occurrence_by_id = occurrences
        .iter()
        .map(|occurrence| (occurrence.occurrence_id.clone(), occurrence))
        .collect::<HashMap<_, _>>();
    let anchor_ids = resolve_anchors(case, &occurrences, &elements, &function_names)?;
    let scope_files = case
        .case
        .scope
        .source_files
        .iter()
        .map(|path| path_key(path))
        .collect::<BTreeSet<_>>();
    let scope_kinds = case
        .case
        .scope
        .edge_kinds
        .iter()
        .map(|kind| edge_kind_name(*kind).to_string())
        .collect::<BTreeSet<_>>();
    let scope_confidences = case
        .case
        .scope
        .confidences
        .iter()
        .map(|confidence| confidence_name(*confidence).to_string())
        .collect::<BTreeSet<_>>();

    let mut observed = BTreeMap::<EdgeKey, String>::new();
    for edge in &flow_edges {
        let from = occurrence_by_id[&edge.from_occurrence_id];
        let to = occurrence_by_id[&edge.to_occurrence_id];
        let from_path = from.relative_path.as_ref().map(|path| path_key(path));
        let to_path = to.relative_path.as_ref().map(|path| path_key(path));
        let key = edge_key(edge);
        if from_path
            .as_ref()
            .is_some_and(|path| scope_files.contains(path))
            && to_path
                .as_ref()
                .is_some_and(|path| scope_files.contains(path))
            && scope_kinds.contains(&key.kind)
            && scope_confidences.contains(&key.confidence)
            && observed.insert(key, edge.edge_id.clone()).is_some()
        {
            return Ok(unscorable_case(
                case,
                format!("duplicate logical flow edge {}", edge.edge_id),
                elapsed_ms,
            ));
        }
    }

    let mut required = BTreeMap::<EdgeKey, &BenchmarkOracleEdge>::new();
    let mut allowed = BTreeMap::<EdgeKey, &BenchmarkOracleEdge>::new();
    let mut forbidden = BTreeMap::<EdgeKey, &BenchmarkOracleEdge>::new();
    for oracle in &case.case.edges {
        let key = EdgeKey {
            kind: edge_kind_name(oracle.kind).to_string(),
            confidence: confidence_name(oracle.confidence).to_string(),
            from_occurrence_id: anchor_ids[&oracle.from].clone(),
            to_occurrence_id: anchor_ids[&oracle.to].clone(),
        };
        match oracle.expect {
            OracleExpectation::Required => {
                required.insert(key, oracle);
            }
            OracleExpectation::Allowed => {
                allowed.insert(key, oracle);
            }
            OracleExpectation::Forbidden => {
                forbidden.insert(key, oracle);
            }
        }
    }

    let strict_counts = score_counts(
        required.keys().cloned().collect(),
        BTreeSet::new(),
        observed.keys().cloned().collect(),
    );
    let adjusted_counts = score_counts(
        required.keys().cloned().collect(),
        allowed.keys().cloned().collect(),
        observed.keys().cloned().collect(),
    );
    let mut mismatches = describe_mismatches(
        case,
        &required,
        &allowed,
        &forbidden,
        &observed,
        &occurrence_by_id,
    );
    let summary_checks = check_summaries(case, &functions, &summaries);
    for check in &summary_checks {
        if !check.passed {
            mismatches.push(BenchmarkMismatch {
                case_id: case.case.id.clone(),
                mismatch_kind: "summary_mismatch".to_string(),
                oracle_id: Some(check.oracle_id.clone()),
                edge_id: None,
                detail: check.issues.join("; "),
            });
        }
    }
    let call_checks = check_calls(case, &functions, &call_facts, &call_bindings);
    for check in &call_checks {
        if !check.passed {
            mismatches.push(BenchmarkMismatch {
                case_id: case.case.id.clone(),
                mismatch_kind: "call_mismatch".to_string(),
                oracle_id: Some(check.oracle_id.clone()),
                edge_id: None,
                detail: check.issues.join("; "),
            });
        }
    }
    let cfg_checks = check_cfg_oracle(case, &blocks, &elements);
    for check in &cfg_checks {
        if !check.passed {
            mismatches.push(BenchmarkMismatch {
                case_id: case.case.id.clone(),
                mismatch_kind: "cfg_mismatch".to_string(),
                oracle_id: Some(check.name.clone()),
                edge_id: None,
                detail: check.detail.clone(),
            });
        }
    }

    let summaries_pass = summary_checks.iter().all(|check| check.passed);
    let calls_pass = call_checks.iter().all(|check| check.passed);
    let cfg_pass = cfg_checks.iter().all(|check| check.passed);
    let strict_pass = strict_counts.false_positive == 0
        && strict_counts.false_negative == 0
        && summaries_pass
        && calls_pass
        && cfg_pass;
    let adjusted_pass = adjusted_counts.false_positive == 0
        && adjusted_counts.false_negative == 0
        && summaries_pass
        && calls_pass
        && cfg_pass;
    let dimensions = dimension_scores(&required, &allowed, &observed);

    Ok(CaseBenchmarkResult {
        case_id: case.case.id.clone(),
        title: case.case.title.clone(),
        category: case.case.category.clone(),
        tier: case.case.tier,
        scorable: true,
        strict_pass,
        adjusted_pass,
        strict: metrics(strict_counts),
        adjusted: metrics(adjusted_counts),
        dimensions,
        summary_checks,
        call_checks,
        cfg_checks,
        integrity_errors: Vec::new(),
        mismatches,
        elapsed_ms,
        flow_manifest: Some(output.outputs.manifest.clone()),
    })
}

#[allow(clippy::too_many_arguments)]
fn validate_flow_integrity(
    manifest: &FlowManifest,
    required_clang_major: u32,
    functions: &[FunctionFact],
    blocks: &[CfgBlockFact],
    cfg_edges: &[CfgEdgeFact],
    elements: &[CfgElementFact],
    occurrences: &[SymbolOccurrenceFact],
    flow_edges: &[FlowEdgeFact],
    call_facts: &[CallFact],
    summaries: &[FunctionSummaryRow],
    call_bindings: &[Value],
    diagnostics: &[Value],
) -> Vec<String> {
    let mut errors = Vec::new();
    if manifest.schema_version != FLOW_SCHEMA_VERSION {
        errors.push(format!(
            "flow schema {} is not supported",
            manifest.schema_version
        ));
    }
    if manifest.collector != TRUE_CFG_COLLECTOR {
        errors.push(format!("collector {} is not true CFG", manifest.collector));
    }
    let version_marker = format!("LLVM {required_clang_major}.");
    if !manifest
        .collector_version
        .as_deref()
        .is_some_and(|version| version.contains(&version_marker))
    {
        errors.push(format!(
            "collector version {:?} does not match Clang major {}",
            manifest.collector_version, required_clang_major
        ));
    }
    if manifest.translation_unit_count == 0
        || manifest.parsed_translation_unit_count != manifest.translation_unit_count
        || manifest.failed_translation_unit_count != 0
    {
        errors.push("not all translation units were parsed successfully".to_string());
    }
    if manifest.diagnostic_count != 0 || !diagnostics.is_empty() {
        errors.push("flow diagnostics are not empty".to_string());
    }
    let counts = [
        ("functions", manifest.function_count, functions.len()),
        ("cfg_blocks", manifest.cfg_block_count, blocks.len()),
        ("cfg_edges", manifest.cfg_edge_count, cfg_edges.len()),
        ("cfg_elements", manifest.cfg_element_count, elements.len()),
        (
            "symbol_occurrences",
            manifest.symbol_occurrence_count,
            occurrences.len(),
        ),
        ("call_facts", manifest.call_fact_count, call_facts.len()),
        ("flow_edges", manifest.flow_edge_count, flow_edges.len()),
        (
            "function_summaries",
            manifest.function_summary_count,
            summaries.len(),
        ),
        (
            "call_bindings",
            manifest.call_binding_count,
            call_bindings.len(),
        ),
    ];
    for (name, expected, actual) in counts {
        if expected != actual {
            errors.push(format!("{name} manifest count {expected} != rows {actual}"));
        }
    }

    let function_ids = functions
        .iter()
        .map(|value| value.function_id.as_str())
        .collect::<HashSet<_>>();
    let block_ids = blocks
        .iter()
        .map(|value| value.block_id.as_str())
        .collect::<HashSet<_>>();
    let element_by_id = elements
        .iter()
        .map(|value| (value.element_id.as_str(), value))
        .collect::<HashMap<_, _>>();
    let occurrence_ids = occurrences
        .iter()
        .map(|value| value.occurrence_id.as_str())
        .collect::<HashSet<_>>();
    let edge_ids = flow_edges
        .iter()
        .map(|value| value.edge_id.as_str())
        .collect::<HashSet<_>>();
    let call_ids = call_facts
        .iter()
        .map(|value| value.call_id.as_str())
        .collect::<HashSet<_>>();
    let summary_ids = summaries
        .iter()
        .map(|value| value.summary_id.as_str())
        .collect::<HashSet<_>>();

    if blocks.iter().any(|block| block.synthetic) || cfg_edges.iter().any(|edge| edge.synthetic) {
        errors.push("synthetic CFG records are present".to_string());
    }
    if functions
        .iter()
        .any(|value| value.collection_status != FlowCollectionStatus::Collected)
        || blocks
            .iter()
            .any(|value| value.collection_status != FlowCollectionStatus::Collected)
        || cfg_edges
            .iter()
            .any(|value| value.collection_status != FlowCollectionStatus::Collected)
        || elements
            .iter()
            .any(|value| value.collection_status != FlowCollectionStatus::Collected)
        || occurrences
            .iter()
            .any(|value| value.collection_status != FlowCollectionStatus::Collected)
        || flow_edges
            .iter()
            .any(|value| value.collection_status != FlowCollectionStatus::Collected)
    {
        errors.push("failed collection rows are present".to_string());
    }
    for block in blocks {
        if !function_ids.contains(block.function_id.as_str()) {
            errors.push(format!("CFG block {} has missing function", block.block_id));
        }
    }
    for edge in cfg_edges {
        if !block_ids.contains(edge.from_block_id.as_str())
            || !block_ids.contains(edge.to_block_id.as_str())
        {
            errors.push(format!("CFG edge {} has a missing endpoint", edge.edge_id));
        }
    }
    for element in elements {
        if !block_ids.contains(element.block_id.as_str()) {
            errors.push(format!(
                "CFG element {} has a missing block",
                element.element_id
            ));
        }
    }
    for occurrence in occurrences {
        match (
            occurrence.cfg_block_id.as_deref(),
            occurrence.cfg_element_id.as_deref(),
        ) {
            (Some(block), Some(element)) => {
                if !block_ids.contains(block) || !element_by_id.contains_key(element) {
                    errors.push(format!(
                        "occurrence {} has a missing CFG binding",
                        occurrence.occurrence_id
                    ));
                }
            }
            (None, None) => {}
            _ => errors.push(format!(
                "occurrence {} has a partial CFG binding",
                occurrence.occurrence_id
            )),
        }
    }
    for edge in flow_edges {
        if !occurrence_ids.contains(edge.from_occurrence_id.as_str())
            || !occurrence_ids.contains(edge.to_occurrence_id.as_str())
        {
            errors.push(format!(
                "flow edge {} has a missing occurrence",
                edge.edge_id
            ));
        }
        let (Some(block), Some(element)) =
            (edge.cfg_block_id.as_deref(), edge.cfg_element_id.as_deref())
        else {
            errors.push(format!("flow edge {} is not CFG-bound", edge.edge_id));
            continue;
        };
        if !block_ids.contains(block)
            || element_by_id
                .get(element)
                .is_none_or(|value| value.block_id != block)
        {
            errors.push(format!(
                "flow edge {} has an invalid CFG binding",
                edge.edge_id
            ));
        }
    }
    for binding in call_bindings {
        if let Some(call_id) = binding["call_id"].as_str() {
            if !call_ids.contains(call_id) {
                errors.push(format!("call binding references missing call {call_id}"));
            }
        }
        if let Some(summary_id) = binding["summary_id"].as_str() {
            if !summary_ids.contains(summary_id) {
                errors.push(format!(
                    "call binding references missing summary {summary_id}"
                ));
            }
        }
        for id in binding["result_occurrence_ids"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            if !occurrence_ids.contains(id) {
                errors.push(format!("call binding references missing occurrence {id}"));
            }
        }
        for id in binding["instantiated_edge_ids"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            if !edge_ids.contains(id) {
                errors.push(format!("call binding references missing edge {id}"));
            }
        }
    }
    errors
}

fn resolve_anchors(
    case: &LoadedCase,
    occurrences: &[SymbolOccurrenceFact],
    elements: &[CfgElementFact],
    function_names: &HashMap<String, String>,
) -> Result<BTreeMap<String, String>, FlowBenchmarkError> {
    let element_kinds = elements
        .iter()
        .map(|element| (element.element_id.as_str(), element.statement_kind.as_str()))
        .collect::<HashMap<_, _>>();
    let mut resolved = BTreeMap::new();
    for anchor in &case.case.anchors {
        let offset = case.anchor_offsets[&anchor.id];
        let file = path_key(&anchor.file);
        let candidates = occurrences
            .iter()
            .filter(|occurrence| {
                occurrence.relative_path.as_ref().map(|path| path_key(path)) == Some(file.clone())
                    && occurrence.range.start.offset == offset
                    && occurrence.target_name.as_deref() == Some(anchor.target_name.as_str())
                    && occurrence.role == anchor.role
                    && anchor
                        .access_path
                        .as_ref()
                        .is_none_or(|value| occurrence.access_path.as_ref() == Some(value))
                    && anchor
                        .confidence
                        .is_none_or(|value| occurrence.confidence == value)
                    && anchor.enclosing_function.as_ref().is_none_or(|name| {
                        occurrence
                            .enclosing_function_id
                            .as_ref()
                            .and_then(|id| function_names.get(id))
                            == Some(name)
                    })
                    && anchor.statement_kind.as_ref().is_none_or(|kind| {
                        occurrence
                            .cfg_element_id
                            .as_deref()
                            .and_then(|id| element_kinds.get(id).copied())
                            == Some(kind.as_str())
                    })
            })
            .collect::<Vec<_>>();
        if candidates.len() != 1 {
            return Err(FlowBenchmarkError::InvalidSuite(format!(
                "case {} anchor {} resolved to {} occurrences at {}:{}",
                case.case.id,
                anchor.id,
                candidates.len(),
                file,
                offset
            )));
        }
        resolved.insert(anchor.id.clone(), candidates[0].occurrence_id.clone());
    }
    Ok(resolved)
}

fn score_counts(
    required: BTreeSet<EdgeKey>,
    allowed: BTreeSet<EdgeKey>,
    observed: BTreeSet<EdgeKey>,
) -> ScoreCounts {
    ScoreCounts {
        true_positive: observed.intersection(&required).count(),
        false_positive: observed
            .iter()
            .filter(|edge| !required.contains(*edge) && !allowed.contains(*edge))
            .count(),
        false_negative: required.difference(&observed).count(),
    }
}

fn metrics(counts: ScoreCounts) -> ScoreMetrics {
    let precision = ratio(
        counts.true_positive,
        counts.true_positive + counts.false_positive,
    );
    let recall = ratio(
        counts.true_positive,
        counts.true_positive + counts.false_negative,
    );
    let f1 = match (precision, recall) {
        (Some(precision), Some(recall)) if precision + recall > 0.0 => {
            Some(2.0 * precision * recall / (precision + recall))
        }
        (Some(_), Some(_)) => Some(0.0),
        _ => None,
    };
    ScoreMetrics {
        counts,
        precision,
        recall,
        f1,
        edge_jaccard: ratio(
            counts.true_positive,
            counts.true_positive + counts.false_positive + counts.false_negative,
        ),
    }
}

fn ratio(numerator: usize, denominator: usize) -> Option<f64> {
    (denominator != 0).then_some(numerator as f64 / denominator as f64)
}

fn dimension_scores(
    required: &BTreeMap<EdgeKey, &BenchmarkOracleEdge>,
    allowed: &BTreeMap<EdgeKey, &BenchmarkOracleEdge>,
    observed: &BTreeMap<EdgeKey, String>,
) -> BTreeMap<String, DualScoreMetrics> {
    let mut dimensions = BTreeSet::new();
    for key in required.keys().chain(allowed.keys()).chain(observed.keys()) {
        dimensions.insert(format!("kind:{}", key.kind));
        dimensions.insert(format!("confidence:{}", key.confidence));
    }
    dimensions
        .into_iter()
        .map(|dimension| {
            let matches = |edge: &EdgeKey| {
                dimension
                    .strip_prefix("kind:")
                    .is_some_and(|value| edge.kind == value)
                    || dimension
                        .strip_prefix("confidence:")
                        .is_some_and(|value| edge.confidence == value)
            };
            let required = required
                .keys()
                .filter(|edge| matches(edge))
                .cloned()
                .collect::<BTreeSet<_>>();
            let allowed = allowed
                .keys()
                .filter(|edge| matches(edge))
                .cloned()
                .collect::<BTreeSet<_>>();
            let observed = observed
                .keys()
                .filter(|edge| matches(edge))
                .cloned()
                .collect::<BTreeSet<_>>();
            let strict = score_counts(required.clone(), BTreeSet::new(), observed.clone());
            let adjusted = score_counts(required, allowed, observed);
            (
                dimension,
                DualScoreMetrics {
                    strict: metrics(strict),
                    adjusted: metrics(adjusted),
                },
            )
        })
        .collect()
}

fn describe_mismatches(
    case: &LoadedCase,
    required: &BTreeMap<EdgeKey, &BenchmarkOracleEdge>,
    allowed: &BTreeMap<EdgeKey, &BenchmarkOracleEdge>,
    forbidden: &BTreeMap<EdgeKey, &BenchmarkOracleEdge>,
    observed: &BTreeMap<EdgeKey, String>,
    occurrences: &HashMap<String, &SymbolOccurrenceFact>,
) -> Vec<BenchmarkMismatch> {
    let mut mismatches = Vec::new();
    for (key, oracle) in required {
        if !observed.contains_key(key) {
            mismatches.push(BenchmarkMismatch {
                case_id: case.case.id.clone(),
                mismatch_kind: "false_negative".to_string(),
                oracle_id: Some(oracle.id.clone()),
                edge_id: None,
                detail: format!("missing required edge {}", describe_edge(key, occurrences)),
            });
        }
    }
    for (key, edge_id) in observed {
        if let Some(oracle) = forbidden.get(key) {
            mismatches.push(BenchmarkMismatch {
                case_id: case.case.id.clone(),
                mismatch_kind: "forbidden_edge".to_string(),
                oracle_id: Some(oracle.id.clone()),
                edge_id: Some(edge_id.clone()),
                detail: format!(
                    "observed forbidden edge {}",
                    describe_edge(key, occurrences)
                ),
            });
        } else if !required.contains_key(key) && !allowed.contains_key(key) {
            mismatches.push(BenchmarkMismatch {
                case_id: case.case.id.clone(),
                mismatch_kind: "false_positive".to_string(),
                oracle_id: None,
                edge_id: Some(edge_id.clone()),
                detail: format!("unexpected edge {}", describe_edge(key, occurrences)),
            });
        } else if allowed.contains_key(key) {
            mismatches.push(BenchmarkMismatch {
                case_id: case.case.id.clone(),
                mismatch_kind: "allowed_conservative_edge".to_string(),
                oracle_id: Some(allowed[key].id.clone()),
                edge_id: Some(edge_id.clone()),
                detail: format!("observed allowed edge {}", describe_edge(key, occurrences)),
            });
        }
    }
    mismatches
}

fn describe_edge(key: &EdgeKey, occurrences: &HashMap<String, &SymbolOccurrenceFact>) -> String {
    format!(
        "{} [{}] {} -> {}",
        key.kind,
        key.confidence,
        describe_occurrence(occurrences[&key.from_occurrence_id]),
        describe_occurrence(occurrences[&key.to_occurrence_id])
    )
}

fn describe_occurrence(occurrence: &SymbolOccurrenceFact) -> String {
    format!(
        "{}:{}:{}({:?})",
        occurrence
            .relative_path
            .as_ref()
            .map(|path| path_key(path))
            .unwrap_or_else(|| occurrence.path.to_string_lossy().into_owned()),
        occurrence.range.start.line,
        occurrence.target_name.as_deref().unwrap_or("<unknown>"),
        occurrence.role
    )
}

fn check_summaries(
    case: &LoadedCase,
    functions: &[FunctionFact],
    summaries: &[FunctionSummaryRow],
) -> Vec<SummaryCheckResult> {
    case.case
        .summaries
        .iter()
        .map(|oracle| {
            let functions = functions
                .iter()
                .filter(|function| {
                    function.qualified_name.as_deref() == Some(oracle.function.as_str())
                        && function.relative_path.as_ref().map(|path| path_key(path))
                            == Some(path_key(&oracle.source_file))
                })
                .collect::<Vec<_>>();
            let mut issues = Vec::new();
            if functions.len() != 1 {
                issues.push(format!(
                    "function selector resolved to {} functions",
                    functions.len()
                ));
            } else {
                let usr = functions[0].usr.as_deref();
                let candidates = summaries
                    .iter()
                    .filter(|summary| summary.function_usr.as_deref() == usr)
                    .collect::<Vec<_>>();
                if candidates.len() != 1 {
                    issues.push(format!(
                        "summary selector resolved to {} summaries",
                        candidates.len()
                    ));
                } else {
                    let actual = candidates[0];
                    if oracle
                        .parameter_count
                        .is_some_and(|value| value != actual.parameter_count)
                    {
                        issues.push(format!(
                            "parameter_count expected {:?}, got {}",
                            oracle.parameter_count, actual.parameter_count
                        ));
                    }
                    let expected_returns = oracle
                        .return_dependencies
                        .iter()
                        .cloned()
                        .collect::<BTreeSet<_>>();
                    if expected_returns != actual.return_dependencies {
                        issues.push(format!(
                            "return_dependencies expected {:?}, got {:?}",
                            expected_returns, actual.return_dependencies
                        ));
                    }
                    if let Some(expected) = &oracle.return_points_to {
                        let expected = expected.iter().cloned().collect::<BTreeSet<_>>();
                        if expected != actual.return_points_to {
                            issues.push(format!(
                                "return_points_to expected {:?}, got {:?}",
                                expected, actual.return_points_to
                            ));
                        }
                    }
                    if oracle
                        .return_points_to_unknown
                        .is_some_and(|value| value != actual.return_points_to_unknown)
                    {
                        issues.push(format!(
                            "return_points_to_unknown expected {:?}, got {}",
                            oracle.return_points_to_unknown, actual.return_points_to_unknown
                        ));
                    }
                    let expected_writes = oracle
                        .write_effects
                        .iter()
                        .map(|effect| {
                            (
                                effect.location.clone(),
                                effect.dependencies.iter().cloned().collect::<BTreeSet<_>>(),
                            )
                        })
                        .collect::<BTreeSet<_>>();
                    let actual_writes = actual
                        .write_effects
                        .iter()
                        .map(|effect| (effect.location.clone(), effect.dependencies.clone()))
                        .collect::<BTreeSet<_>>();
                    if expected_writes != actual_writes {
                        issues.push(format!(
                            "write_effects expected {:?}, got {:?}",
                            expected_writes, actual_writes
                        ));
                    }
                    if oracle.unknown.is_some_and(|value| value != actual.unknown) {
                        issues.push(format!(
                            "unknown expected {:?}, got {} ({:?})",
                            oracle.unknown, actual.unknown, actual.unknown_reasons
                        ));
                    }
                    if oracle
                        .recursive
                        .is_some_and(|value| value != actual.recursive)
                    {
                        issues.push(format!(
                            "recursive expected {:?}, got {}",
                            oracle.recursive, actual.recursive
                        ));
                    }
                }
            }
            SummaryCheckResult {
                oracle_id: oracle.id.clone(),
                passed: issues.is_empty(),
                issues,
            }
        })
        .collect()
}

fn check_calls(
    case: &LoadedCase,
    functions: &[FunctionFact],
    calls: &[CallFact],
    bindings: &[Value],
) -> Vec<SummaryCheckResult> {
    let function_name_by_id = functions
        .iter()
        .map(|function| {
            (
                function.function_id.as_str(),
                function.qualified_name.as_deref().unwrap_or(""),
            )
        })
        .collect::<HashMap<_, _>>();
    let function_name_by_usr = functions
        .iter()
        .filter_map(|function| {
            Some((
                function.usr.as_deref()?,
                function.qualified_name.as_deref().unwrap_or(""),
            ))
        })
        .collect::<HashMap<_, _>>();

    case.case
        .calls
        .iter()
        .map(|oracle| {
            let candidates = calls
                .iter()
                .filter(|call| {
                    call.enclosing_function_id
                        .as_deref()
                        .and_then(|id| function_name_by_id.get(id).copied())
                        == Some(oracle.enclosing_function.as_str())
                })
                .collect::<Vec<_>>();
            let mut issues = Vec::new();
            if candidates.len() != 1 {
                issues.push(format!(
                    "call selector resolved to {} calls",
                    candidates.len()
                ));
            } else {
                let actual = candidates[0];
                if actual.dispatch_kind != oracle.dispatch_kind {
                    issues.push(format!(
                        "dispatch_kind expected {:?}, got {:?}",
                        oracle.dispatch_kind, actual.dispatch_kind
                    ));
                }
                let expected_targets = oracle
                    .candidate_functions
                    .iter()
                    .cloned()
                    .collect::<BTreeSet<_>>();
                let actual_targets = actual
                    .candidate_callee_usrs
                    .iter()
                    .map(|usr| {
                        function_name_by_usr
                            .get(usr.as_str())
                            .copied()
                            .unwrap_or(usr.as_str())
                            .to_string()
                    })
                    .collect::<BTreeSet<_>>();
                if expected_targets != actual_targets {
                    issues.push(format!(
                        "candidate_functions expected {:?}, got {:?}",
                        expected_targets, actual_targets
                    ));
                }
                if actual.target_set_complete != oracle.target_set_complete {
                    issues.push(format!(
                        "target_set_complete expected {}, got {}",
                        oracle.target_set_complete, actual.target_set_complete
                    ));
                }
                if oracle
                    .receiver_present
                    .is_some_and(|value| value == actual.receiver_occurrence_ids.is_empty())
                {
                    issues.push(format!(
                        "receiver_present expected {:?}, got {}",
                        oracle.receiver_present,
                        !actual.receiver_occurrence_ids.is_empty()
                    ));
                }
                if oracle
                    .result_present
                    .is_some_and(|value| value != actual.result_occurrence_id.is_some())
                {
                    issues.push(format!(
                        "result_present expected {:?}, got {}",
                        oracle.result_present,
                        actual.result_occurrence_id.is_some()
                    ));
                }
                let matching_bindings = bindings
                    .iter()
                    .filter(|binding| binding["call_id"].as_str() == Some(actual.call_id.as_str()))
                    .collect::<Vec<_>>();
                if matching_bindings.len() != 1 {
                    issues.push(format!(
                        "call binding selector resolved to {} bindings",
                        matching_bindings.len()
                    ));
                } else {
                    let fallback = matching_bindings[0]["fallback_reason"].as_str();
                    if fallback != oracle.fallback_reason.as_deref() {
                        issues.push(format!(
                            "fallback_reason expected {:?}, got {:?}",
                            oracle.fallback_reason, fallback
                        ));
                    }
                }
            }
            SummaryCheckResult {
                oracle_id: oracle.id.clone(),
                passed: issues.is_empty(),
                issues,
            }
        })
        .collect()
}

fn check_cfg_oracle(
    case: &LoadedCase,
    blocks: &[CfgBlockFact],
    elements: &[CfgElementFact],
) -> Vec<CheckResult> {
    let Some(oracle) = &case.case.cfg else {
        return Vec::new();
    };
    let scope = case
        .case
        .scope
        .source_files
        .iter()
        .map(|path| path_key(path))
        .collect::<BTreeSet<_>>();
    let scoped_blocks = blocks
        .iter()
        .filter(|block| {
            block
                .relative_path
                .as_ref()
                .map(|path| scope.contains(&path_key(path)))
                .unwrap_or(false)
        })
        .collect::<Vec<_>>();
    let scoped_elements = elements
        .iter()
        .filter(|element| {
            element
                .relative_path
                .as_ref()
                .map(|path| scope.contains(&path_key(path)))
                .unwrap_or(false)
        })
        .collect::<Vec<_>>();
    let mut checks = Vec::new();
    if let Some(minimum) = oracle.minimum_block_count {
        checks.push(CheckResult {
            name: "minimum_block_count".to_string(),
            passed: scoped_blocks.len() >= minimum,
            detail: format!("expected at least {minimum}, got {}", scoped_blocks.len()),
        });
    }
    for expected in &oracle.required_statement_kinds {
        let found = scoped_elements
            .iter()
            .any(|element| element.statement_kind.contains(expected));
        checks.push(CheckResult {
            name: format!("statement_kind:{expected}"),
            passed: found,
            detail: if found {
                format!("found statement kind containing {expected}")
            } else {
                format!("missing statement kind containing {expected}")
            },
        });
    }
    checks
}

fn edge_key(edge: &FlowEdgeFact) -> EdgeKey {
    EdgeKey {
        kind: edge_kind_name(edge.kind).to_string(),
        confidence: confidence_name(edge.confidence).to_string(),
        from_occurrence_id: edge.from_occurrence_id.clone(),
        to_occurrence_id: edge.to_occurrence_id.clone(),
    }
}

fn edge_kind_name(kind: FlowEdgeKind) -> &'static str {
    match kind {
        FlowEdgeKind::Initializer => "initializer",
        FlowEdgeKind::Assignment => "assignment",
        FlowEdgeKind::CallArgument => "call_argument",
        FlowEdgeKind::ReturnValue => "return_value",
        FlowEdgeKind::FieldAccess => "field_access",
        FlowEdgeKind::ConservativeEscape => "conservative_escape",
        FlowEdgeKind::DefUse => "def_use",
    }
}

fn confidence_name(confidence: FlowConfidence) -> &'static str {
    match confidence {
        FlowConfidence::CompilerAst => "compiler_ast",
        FlowConfidence::SyntacticIntraProcedural => "syntactic_intra_procedural",
        FlowConfidence::LocalAlias => "local_alias",
        FlowConfidence::SyntheticCfg => "synthetic_cfg",
        FlowConfidence::ConservativeUnknown => "conservative_unknown",
        FlowConfidence::CfgReachingDefinition => "cfg_reaching_definition",
        FlowConfidence::InterproceduralSummary => "interprocedural_summary",
    }
}

fn unscorable_case(case: &LoadedCase, error: String, elapsed_ms: u128) -> CaseBenchmarkResult {
    CaseBenchmarkResult {
        case_id: case.case.id.clone(),
        title: case.case.title.clone(),
        category: case.case.category.clone(),
        tier: case.case.tier,
        scorable: false,
        strict_pass: false,
        adjusted_pass: false,
        strict: metrics(ScoreCounts::default()),
        adjusted: metrics(ScoreCounts::default()),
        dimensions: BTreeMap::new(),
        summary_checks: Vec::new(),
        call_checks: Vec::new(),
        cfg_checks: Vec::new(),
        integrity_errors: vec![error.clone()],
        mismatches: vec![BenchmarkMismatch {
            case_id: case.case.id.clone(),
            mismatch_kind: "unscorable".to_string(),
            oracle_id: None,
            edge_id: None,
            detail: error,
        }],
        elapsed_ms,
        flow_manifest: None,
    }
}

fn build_report(
    suite: &FlowBenchmarkSuite,
    results: Vec<CaseBenchmarkResult>,
    elapsed_ms: u128,
) -> FlowBenchmarkReport {
    let aggregate = aggregate(results.iter());
    let summary_total = results
        .iter()
        .map(|result| result.summary_checks.len())
        .sum::<usize>();
    let summary_passed = results
        .iter()
        .flat_map(|result| &result.summary_checks)
        .filter(|check| check.passed)
        .count();
    let call_total = results
        .iter()
        .map(|result| result.call_checks.len())
        .sum::<usize>();
    let call_passed = results
        .iter()
        .flat_map(|result| &result.call_checks)
        .filter(|check| check.passed)
        .count();
    FlowBenchmarkReport {
        schema_version: FLOW_BENCHMARK_SCHEMA_VERSION,
        suite_id: suite.suite_id.clone(),
        suite_version: suite.suite_version.clone(),
        required_clang_major: suite.required_clang_major,
        case_count: results.len(),
        scorable_case_count: aggregate.scorable_case_count,
        strict_passed_case_count: aggregate.strict_passed_case_count,
        adjusted_passed_case_count: aggregate.adjusted_passed_case_count,
        metrics_complete: aggregate.scorable_case_count == results.len(),
        strict: aggregate.strict.clone(),
        adjusted: aggregate.adjusted.clone(),
        strict_case_pass_rate: ratio(aggregate.strict_passed_case_count, results.len()),
        adjusted_case_pass_rate: ratio(aggregate.adjusted_passed_case_count, results.len()),
        summary_check_pass_rate: ratio(summary_passed, summary_total),
        call_check_pass_rate: ratio(call_passed, call_total),
        by_category: aggregate_groups(&results, |result| result.category.clone()),
        by_tier: aggregate_groups(&results, |result| tier_name(result.tier).to_string()),
        by_edge_kind: aggregate_dimensions(&results, "kind:"),
        by_confidence: aggregate_dimensions(&results, "confidence:"),
        elapsed_ms,
        peak_memory_bytes: None,
        case_results: results,
    }
}

fn aggregate<'a>(results: impl Iterator<Item = &'a CaseBenchmarkResult>) -> AggregateMetrics {
    let results = results.collect::<Vec<_>>();
    let mut strict = ScoreCounts::default();
    let mut adjusted = ScoreCounts::default();
    let mut strict_f1 = Vec::new();
    let mut adjusted_f1 = Vec::new();
    for result in &results {
        if !result.scorable {
            continue;
        }
        strict.add(result.strict.counts);
        adjusted.add(result.adjusted.counts);
        if let Some(value) = result.strict.f1 {
            strict_f1.push(value);
        }
        if let Some(value) = result.adjusted.f1 {
            adjusted_f1.push(value);
        }
    }
    AggregateMetrics {
        case_count: results.len(),
        scorable_case_count: results.iter().filter(|result| result.scorable).count(),
        strict_passed_case_count: results.iter().filter(|result| result.strict_pass).count(),
        adjusted_passed_case_count: results.iter().filter(|result| result.adjusted_pass).count(),
        strict: metrics(strict),
        adjusted: metrics(adjusted),
        strict_macro_f1: mean(&strict_f1),
        adjusted_macro_f1: mean(&adjusted_f1),
    }
}

fn aggregate_groups(
    results: &[CaseBenchmarkResult],
    key: impl Fn(&CaseBenchmarkResult) -> String,
) -> BTreeMap<String, AggregateMetrics> {
    let mut groups = BTreeMap::<String, Vec<&CaseBenchmarkResult>>::new();
    for result in results {
        groups.entry(key(result)).or_default().push(result);
    }
    groups
        .into_iter()
        .map(|(key, values)| (key, aggregate(values.into_iter())))
        .collect()
}

fn aggregate_dimensions(
    results: &[CaseBenchmarkResult],
    prefix: &str,
) -> BTreeMap<String, AggregateMetrics> {
    let names = results
        .iter()
        .flat_map(|result| result.dimensions.keys())
        .filter_map(|name| name.strip_prefix(prefix))
        .map(str::to_string)
        .collect::<BTreeSet<_>>();
    names
        .into_iter()
        .map(|name| {
            let key = format!("{prefix}{name}");
            let synthetic = results
                .iter()
                .filter_map(|result| {
                    result
                        .dimensions
                        .get(&key)
                        .map(|metrics| CaseBenchmarkResult {
                            case_id: result.case_id.clone(),
                            title: result.title.clone(),
                            category: result.category.clone(),
                            tier: result.tier,
                            scorable: result.scorable,
                            strict_pass: metrics.strict.counts.false_positive == 0
                                && metrics.strict.counts.false_negative == 0,
                            adjusted_pass: metrics.adjusted.counts.false_positive == 0
                                && metrics.adjusted.counts.false_negative == 0,
                            strict: metrics.strict.clone(),
                            adjusted: metrics.adjusted.clone(),
                            dimensions: BTreeMap::new(),
                            summary_checks: Vec::new(),
                            call_checks: Vec::new(),
                            cfg_checks: Vec::new(),
                            integrity_errors: Vec::new(),
                            mismatches: Vec::new(),
                            elapsed_ms: result.elapsed_ms,
                            flow_manifest: result.flow_manifest.clone(),
                        })
                })
                .collect::<Vec<_>>();
            (name, aggregate(synthetic.iter()))
        })
        .collect()
}

fn mean(values: &[f64]) -> Option<f64> {
    (!values.is_empty()).then(|| values.iter().sum::<f64>() / values.len() as f64)
}

fn write_report(
    out_dir: &Path,
    report: FlowBenchmarkReport,
) -> Result<FlowBenchmarkOutput, FlowBenchmarkError> {
    let report_json = out_dir.join("flow_benchmark_report.json");
    let report_markdown = out_dir.join("flow_benchmark_report.md");
    let case_results_jsonl = out_dir.join("case_results.jsonl");
    let mismatches_jsonl = out_dir.join("mismatches.jsonl");
    write_json_pretty(&report_json, &report)?;
    fs::write(&report_markdown, render_markdown(&report)).map_err(|source| {
        FlowBenchmarkError::Io {
            path: report_markdown.clone(),
            source,
        }
    })?;
    write_jsonl(&case_results_jsonl, report.case_results.iter())?;
    write_jsonl(
        &mismatches_jsonl,
        report
            .case_results
            .iter()
            .flat_map(|result| result.mismatches.iter()),
    )?;
    Ok(FlowBenchmarkOutput {
        report,
        report_json,
        report_markdown,
        case_results_jsonl,
        mismatches_jsonl,
    })
}

fn render_markdown(report: &FlowBenchmarkReport) -> String {
    let percent = |value: Option<f64>| {
        value
            .map(|value| format!("{:.2}%", value * 100.0))
            .unwrap_or_else(|| "n/a".to_string())
    };
    let mut out = String::new();
    out.push_str(&format!("# Flow benchmark: {}\n\n", report.suite_id));
    out.push_str(&format!("- Suite version: `{}`\n", report.suite_version));
    out.push_str(&format!(
        "- Cases: {} total, {} scorable\n",
        report.case_count, report.scorable_case_count
    ));
    out.push_str(&format!(
        "- Metrics complete: `{}`\n",
        report.metrics_complete
    ));
    out.push_str("- Traditional accuracy is not reported because there is no finite true-negative edge universe.\n\n");
    out.push_str("| Track | Precision | Recall | F1 | Edge Jaccard | TP | FP | FN |\n");
    out.push_str("|---|---:|---:|---:|---:|---:|---:|---:|\n");
    for (name, metrics) in [("Strict", &report.strict), ("Adjusted", &report.adjusted)] {
        out.push_str(&format!(
            "| {name} | {} | {} | {} | {} | {} | {} | {} |\n",
            percent(metrics.precision),
            percent(metrics.recall),
            percent(metrics.f1),
            percent(metrics.edge_jaccard),
            metrics.counts.true_positive,
            metrics.counts.false_positive,
            metrics.counts.false_negative
        ));
    }
    out.push_str("\n## Cases\n\n");
    out.push_str("| Case | Category | Tier | Scorable | Strict | Adjusted |\n");
    out.push_str("|---|---|---|---:|---:|---:|\n");
    for case in &report.case_results {
        out.push_str(&format!(
            "| `{}` | {} | {} | {} | {} | {} |\n",
            case.case_id,
            case.category,
            tier_name(case.tier),
            case.scorable,
            case.strict_pass,
            case.adjusted_pass
        ));
    }
    out
}

fn validate_relative_path(path: &Path, label: &str) -> Result<(), FlowBenchmarkError> {
    if path.as_os_str().is_empty()
        || path.is_absolute()
        || path.components().any(|component| {
            matches!(
                component,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        return Err(FlowBenchmarkError::InvalidSuite(format!(
            "{label} must be a safe relative path: {}",
            path.display()
        )));
    }
    Ok(())
}

fn find_all(haystack: &[u8], needle: &[u8]) -> Vec<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return Vec::new();
    }
    haystack
        .windows(needle.len())
        .enumerate()
        .filter_map(|(index, value)| (value == needle).then_some(index))
        .collect()
}

fn path_key(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

fn tier_name(tier: BenchmarkTier) -> &'static str {
    match tier {
        BenchmarkTier::Core => "core",
        BenchmarkTier::Challenge => "challenge",
    }
}

fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T, FlowBenchmarkError> {
    let contents = fs::read_to_string(path).map_err(|source| FlowBenchmarkError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    serde_json::from_str(&contents).map_err(|source| FlowBenchmarkError::Json {
        path: path.to_path_buf(),
        source,
    })
}

fn read_jsonl<T: DeserializeOwned>(path: &Path) -> Result<Vec<T>, FlowBenchmarkError> {
    let file = File::open(path).map_err(|source| FlowBenchmarkError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut values = Vec::new();
    for line in BufReader::new(file).lines() {
        let line = line.map_err(|source| FlowBenchmarkError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        if line.trim().is_empty() {
            continue;
        }
        values.push(
            serde_json::from_str(&line).map_err(|source| FlowBenchmarkError::Json {
                path: path.to_path_buf(),
                source,
            })?,
        );
    }
    Ok(values)
}

fn write_json_pretty<T: Serialize>(path: &Path, value: &T) -> Result<(), FlowBenchmarkError> {
    let file = File::create(path).map_err(|source| FlowBenchmarkError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    serde_json::to_writer_pretty(BufWriter::new(file), value).map_err(|source| {
        FlowBenchmarkError::Json {
            path: path.to_path_buf(),
            source,
        }
    })
}

fn write_jsonl<'a, T: Serialize + 'a>(
    path: &Path,
    values: impl Iterator<Item = &'a T>,
) -> Result<(), FlowBenchmarkError> {
    let file = File::create(path).map_err(|source| FlowBenchmarkError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut writer = BufWriter::new(file);
    for value in values {
        serde_json::to_writer(&mut writer, value).map_err(|source| FlowBenchmarkError::Json {
            path: path.to_path_buf(),
            source,
        })?;
        writer
            .write_all(b"\n")
            .map_err(|source| FlowBenchmarkError::Io {
                path: path.to_path_buf(),
                source,
            })?;
    }
    writer.flush().map_err(|source| FlowBenchmarkError::Io {
        path: path.to_path_buf(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(name: &str) -> EdgeKey {
        EdgeKey {
            kind: "def_use".to_string(),
            confidence: "cfg_reaching_definition".to_string(),
            from_occurrence_id: format!("{name}:from"),
            to_occurrence_id: format!("{name}:to"),
        }
    }

    #[test]
    fn dual_scoring_penalizes_allowed_edges_only_in_strict_track() {
        let required = BTreeSet::from([key("required")]);
        let allowed = BTreeSet::from([key("allowed")]);
        let observed = BTreeSet::from([key("required"), key("allowed"), key("unexpected")]);

        let strict = score_counts(required.clone(), BTreeSet::new(), observed.clone());
        let adjusted = score_counts(required, allowed, observed);

        assert_eq!(
            strict,
            ScoreCounts {
                true_positive: 1,
                false_positive: 2,
                false_negative: 0,
            }
        );
        assert_eq!(
            adjusted,
            ScoreCounts {
                true_positive: 1,
                false_positive: 1,
                false_negative: 0,
            }
        );
        assert_eq!(metrics(strict).edge_jaccard, Some(1.0 / 3.0));
        assert_eq!(metrics(adjusted).edge_jaccard, Some(0.5));
    }

    #[test]
    fn empty_prediction_universe_has_no_invented_score() {
        let metrics = metrics(ScoreCounts::default());
        assert_eq!(metrics.precision, None);
        assert_eq!(metrics.recall, None);
        assert_eq!(metrics.f1, None);
        assert_eq!(metrics.edge_jaccard, None);
    }

    #[test]
    fn unsafe_relative_paths_are_rejected() {
        assert!(validate_relative_path(Path::new("../outside.cc"), "source").is_err());
        assert!(validate_relative_path(Path::new("case.cc"), "source").is_ok());
    }

    #[test]
    fn checked_in_suite_is_structurally_valid() {
        let suite = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("benchmarks")
            .join("flow-correctness")
            .join("suite.json");
        let validation = validate_flow_benchmark_suite(&suite).unwrap();
        assert_eq!(validation.case_count, 26);
        assert_eq!(validation.tier_counts["core"], 26);
        assert!(!validation.tier_counts.contains_key("challenge"));
    }
}
