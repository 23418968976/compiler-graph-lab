use compiler_graph_lab::clang_deps::scan_project_dependencies;
use compiler_graph_lab::compile_db::{
    discover_compile_database, load_compile_database, normalize_path, translation_units,
    CompileDbError,
};
use compiler_graph_lab::compiler_facts::{
    dump_compiler_facts, CompilerFactDumpOutput, CompilerFactDumpRequest, CompilerFactError,
};
use compiler_graph_lab::facts_scip_compare::{
    compare_facts_to_scip, FactsScipCompareError, FactsScipCompareOutput,
};
use compiler_graph_lab::flow_benchmark::{
    run_flow_benchmark, validate_flow_benchmark_suite, BenchmarkTier, FlowBenchmarkError,
    FlowBenchmarkRequest,
};
use compiler_graph_lab::flow_facts::{
    dump_flow_facts_with_options, FlowExecutionOptions, FlowFactDumpOutput, FlowFactDumpRequest,
    FlowFactError, FlowToolRunner,
};
use compiler_graph_lab::model::ProjectSourceSnapshot;
use compiler_graph_lab::program_graph::{
    build_program_graph, ProgramGraphError, ProgramGraphOutput, ProgramGraphRequest,
};
use compiler_graph_lab::report::{
    write_scip_coverage_reports, write_snapshot_reports, ReportError, ReportOutputs,
};
use compiler_graph_lab::reverse_compile::{
    verify_compile_graph, ReverseCompileError, ReverseCompileOutput, ReverseCompileRequest,
    ReverseCompileRunner,
};
use compiler_graph_lab::scip_compare::{compare_scip_coverage, ScipCompareError};
use compiler_graph_lab::source_reader::build_project_source_snapshot;
use compiler_graph_lab::trace_graph::{
    build_trace_graph, TraceGraphError, TraceGraphOutput, TraceGraphRequest,
};
use compiler_graph_lab::trace_runner::{
    run_trace, TraceDirection, TraceOutputFilters, TraceRunError, TraceRunFilters, TraceRunLimits,
    TraceRunOutput, TraceRunRequest, TraceStart, TraceTraversalFilters,
};
use compiler_graph_lab::verified_flow::{
    run_verified_dump_flow_facts, VerifiedFlowError, VerifiedFlowOutput, VerifiedFlowRequest,
};
use serde::Serialize;
use std::env;
use std::error::Error;
use std::fmt;
use std::path::{Path, PathBuf};

fn main() {
    if let Err(error) = run() {
        eprintln!("{}", error);
        std::process::exit(error.exit_code());
    }
}

fn run() -> Result<(), AppError> {
    let cli = Cli::parse(env::args().skip(1))?;

    match cli.command {
        Command::Discover {
            project_root,
            compdb,
        } => {
            let discovery = discover_compile_database(&project_root, compdb.as_deref());
            print_json(&discovery)?;
        }
        Command::Snapshot {
            project_root,
            compdb,
            out_dir,
        } => {
            let entries = load_compile_database(&compdb)?;
            let units = translation_units(&entries);
            let scans = scan_project_dependencies(&units);
            let snapshot = build_project_source_snapshot(&project_root, &compdb, &units, &scans);
            let reports = write_snapshot_reports(&out_dir, &snapshot)?;
            print_json(&SnapshotCliOutput::new(reports, snapshot))?;
        }
        Command::CompareScip {
            project_root,
            snapshot,
            scip,
            out_dir,
        } => {
            let report = compare_scip_coverage(&project_root, &snapshot, &scip)?;
            let reports = write_scip_coverage_reports(&out_dir, &report)?;
            print_json(&ScipCoverageCliOutput::new(reports, report))?;
        }
        Command::DumpFacts {
            project_root,
            compdb,
            out_dir,
            libclang_path,
            source_only,
        } => {
            let output = dump_compiler_facts(&CompilerFactDumpRequest {
                project_root,
                compile_db_path: compdb,
                out_dir,
                libclang_path,
                collect_clang_facts: !source_only,
            })?;
            print_json(&CompilerFactCliOutput::new(output))?;
        }
        Command::CompareFactsScip {
            manifest,
            scip,
            out_dir,
        } => {
            let output = compare_facts_to_scip(&manifest, &scip, &out_dir)?;
            print_json(&FactsScipCompareCliOutput::new(output))?;
        }
        Command::ValidateFlowBenchmark { suite } => {
            let output = validate_flow_benchmark_suite(&suite)?;
            print_json(&output)?;
        }
        Command::RunFlowBenchmark {
            suite,
            out_dir,
            tool_path,
            tool_runner,
            wsl_tool_path,
            c_compiler,
            cxx_compiler,
            case_ids,
            execution,
        } => {
            let output = run_flow_benchmark(&FlowBenchmarkRequest {
                suite_path: suite,
                out_dir,
                tool_runner,
                tool_path,
                wsl_tool_path,
                c_compiler,
                cxx_compiler,
                case_ids,
                execution,
            })?;
            let report_path = output.report_json.clone();
            let has_unscorable = !output.report.metrics_complete;
            let core_gate_pass = output
                .report
                .case_results
                .iter()
                .filter(|case| case.tier == BenchmarkTier::Core)
                .all(|case| case.adjusted_pass);
            print_json(&output)?;
            if has_unscorable {
                return Err(AppError::FlowBenchmarkUnscorable(report_path));
            }
            if !core_gate_pass {
                return Err(AppError::FlowBenchmarkMismatch(report_path));
            }
        }
        Command::DumpFlowFacts {
            project_root,
            compdb,
            out_dir,
            tool_path,
            tool_runner,
            wsl_tool_path,
            execution,
        } => {
            let output = dump_flow_facts_with_options(
                &FlowFactDumpRequest {
                    project_root,
                    compile_db_path: compdb,
                    out_dir,
                    tool_runner,
                    tool_path,
                    wsl_tool_path,
                },
                &execution,
            )?;
            print_json(&FlowFactCliOutput::new(output))?;
        }
        Command::VerifyCompileGraph {
            project_root,
            compdb,
            out_dir,
            runner,
            compiler_override,
        } => {
            let output = verify_compile_graph(&ReverseCompileRequest {
                project_root,
                compile_db_path: compdb,
                out_dir,
                runner,
                compiler_override,
            })?;
            print_json(&ReverseCompileCliOutput::new(output))?;
        }
        Command::VerifiedDumpFlowFacts {
            project_root,
            compdb,
            out_dir,
            runner,
            tool_path,
            wsl_tool_path,
            compiler_override,
            execution,
        } => {
            let output = run_verified_dump_flow_facts(&VerifiedFlowRequest {
                project_root,
                compile_db_path: compdb,
                out_dir,
                runner,
                tool_path,
                wsl_tool_path,
                compiler_override,
                flow_execution: execution,
            })?;
            print_json(&VerifiedFlowCliOutput::new(output))?;
        }
        Command::BuildProgramGraph {
            verified_pipeline_manifest,
            out_dir,
        } => {
            let output = build_program_graph(&ProgramGraphRequest {
                verified_pipeline_manifest,
                out_dir,
            })?;
            print_json(&ProgramGraphCliOutput::new(output))?;
        }
        Command::BuildTraceGraph {
            program_graph_manifest,
            out_dir,
            emit_audit_jsonl,
            emit_keysets,
        } => {
            let output = build_trace_graph(&TraceGraphRequest {
                program_graph_manifest,
                out_dir,
                emit_audit_jsonl,
                emit_keysets,
            })?;
            print_json(&TraceGraphCliOutput::new(output))?;
        }
        Command::TraceGraph {
            trace_graph_manifest,
            out_dir,
            start,
            direction,
            limits,
            filters,
        } => {
            let output = run_trace(&TraceRunRequest {
                trace_graph_manifest,
                out_dir,
                start,
                direction,
                limits,
                filters,
            })?;
            print_json(&TraceRunCliOutput::new(output))?;
        }
    }

    Ok(())
}

fn print_json<T: Serialize>(value: &T) -> Result<(), AppError> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

#[derive(Debug, Clone, Serialize)]
struct SnapshotCliOutput {
    reports: ReportOutputsSerde,
    snapshot: ProjectSourceSnapshot,
}

impl From<ReportOutputs> for ReportOutputsSerde {
    fn from(value: ReportOutputs) -> Self {
        Self {
            json_path: value.json_path,
            markdown_path: value.markdown_path,
        }
    }
}

impl SnapshotCliOutput {
    fn new(reports: ReportOutputs, snapshot: ProjectSourceSnapshot) -> Self {
        Self {
            reports: reports.into(),
            snapshot,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
struct ScipCoverageCliOutput {
    reports: ReportOutputsSerde,
    coverage: compiler_graph_lab::model::ScipCoverageReport,
}

impl ScipCoverageCliOutput {
    fn new(
        reports: ReportOutputs,
        coverage: compiler_graph_lab::model::ScipCoverageReport,
    ) -> Self {
        Self {
            reports: reports.into(),
            coverage,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
struct CompilerFactCliOutput {
    manifest_path: PathBuf,
    manifest: compiler_graph_lab::compiler_facts::CompilerFactManifest,
}

impl CompilerFactCliOutput {
    fn new(output: CompilerFactDumpOutput) -> Self {
        Self {
            manifest_path: output.outputs.manifest,
            manifest: output.manifest,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
struct FactsScipCompareCliOutput {
    reports: FactsScipCompareReportsSerde,
    report: compiler_graph_lab::facts_scip_compare::FactsScipCompareReport,
}

impl FactsScipCompareCliOutput {
    fn new(output: FactsScipCompareOutput) -> Self {
        Self {
            reports: FactsScipCompareReportsSerde {
                json_path: output.outputs.json,
                markdown_path: output.outputs.markdown,
            },
            report: output.report,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
struct FlowFactCliOutput {
    manifest_path: PathBuf,
    manifest: compiler_graph_lab::flow_facts::FlowManifest,
}

impl FlowFactCliOutput {
    fn new(output: FlowFactDumpOutput) -> Self {
        Self {
            manifest_path: output.outputs.manifest,
            manifest: output.manifest,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
struct ReverseCompileCliOutput {
    json_path: PathBuf,
    markdown_path: PathBuf,
    report: compiler_graph_lab::reverse_compile::ReverseCompileReport,
}

impl ReverseCompileCliOutput {
    fn new(output: ReverseCompileOutput) -> Self {
        Self {
            json_path: output.outputs.json,
            markdown_path: output.outputs.markdown,
            report: output.report,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
struct VerifiedFlowCliOutput {
    manifest_path: PathBuf,
    manifest: compiler_graph_lab::verified_flow::VerifiedPipelineManifest,
}

impl VerifiedFlowCliOutput {
    fn new(output: VerifiedFlowOutput) -> Self {
        Self {
            manifest_path: output.outputs.pipeline_manifest,
            manifest: output.manifest,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
struct ProgramGraphCliOutput {
    manifest_path: PathBuf,
    manifest: compiler_graph_lab::program_graph::ProgramGraphManifest,
}

impl ProgramGraphCliOutput {
    fn new(output: ProgramGraphOutput) -> Self {
        Self {
            manifest_path: output.outputs.manifest,
            manifest: output.manifest,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
struct TraceGraphCliOutput {
    manifest_path: PathBuf,
    manifest: compiler_graph_lab::trace_graph::TraceGraphManifest,
}

impl TraceGraphCliOutput {
    fn new(output: TraceGraphOutput) -> Self {
        Self {
            manifest_path: output.outputs.manifest,
            manifest: output.manifest,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
struct TraceRunCliOutput {
    manifest_path: PathBuf,
    manifest: compiler_graph_lab::trace_runner::TraceRunManifest,
}

impl TraceRunCliOutput {
    fn new(output: TraceRunOutput) -> Self {
        Self {
            manifest_path: output.outputs.manifest,
            manifest: output.manifest,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
struct FactsScipCompareReportsSerde {
    json_path: PathBuf,
    markdown_path: PathBuf,
}

#[derive(Debug, Clone, Serialize)]
struct ReportOutputsSerde {
    json_path: PathBuf,
    markdown_path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Cli {
    command: Command,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Command {
    Discover {
        project_root: PathBuf,
        compdb: Option<PathBuf>,
    },
    Snapshot {
        project_root: PathBuf,
        compdb: PathBuf,
        out_dir: PathBuf,
    },
    CompareScip {
        project_root: PathBuf,
        snapshot: PathBuf,
        scip: PathBuf,
        out_dir: PathBuf,
    },
    DumpFacts {
        project_root: PathBuf,
        compdb: PathBuf,
        out_dir: PathBuf,
        libclang_path: Option<PathBuf>,
        source_only: bool,
    },
    CompareFactsScip {
        manifest: PathBuf,
        scip: PathBuf,
        out_dir: PathBuf,
    },
    ValidateFlowBenchmark {
        suite: PathBuf,
    },
    RunFlowBenchmark {
        suite: PathBuf,
        out_dir: PathBuf,
        tool_path: Option<PathBuf>,
        tool_runner: FlowToolRunner,
        wsl_tool_path: Option<String>,
        c_compiler: Option<String>,
        cxx_compiler: Option<String>,
        case_ids: Vec<String>,
        execution: FlowExecutionOptions,
    },
    DumpFlowFacts {
        project_root: PathBuf,
        compdb: PathBuf,
        out_dir: PathBuf,
        tool_path: Option<PathBuf>,
        tool_runner: FlowToolRunner,
        wsl_tool_path: Option<String>,
        execution: FlowExecutionOptions,
    },
    VerifyCompileGraph {
        project_root: PathBuf,
        compdb: PathBuf,
        out_dir: PathBuf,
        runner: ReverseCompileRunner,
        compiler_override: Option<String>,
    },
    VerifiedDumpFlowFacts {
        project_root: PathBuf,
        compdb: PathBuf,
        out_dir: PathBuf,
        runner: ReverseCompileRunner,
        tool_path: Option<PathBuf>,
        wsl_tool_path: Option<String>,
        compiler_override: Option<String>,
        execution: FlowExecutionOptions,
    },
    BuildProgramGraph {
        verified_pipeline_manifest: PathBuf,
        out_dir: PathBuf,
    },
    BuildTraceGraph {
        program_graph_manifest: PathBuf,
        out_dir: PathBuf,
        emit_audit_jsonl: bool,
        emit_keysets: bool,
    },
    TraceGraph {
        trace_graph_manifest: PathBuf,
        out_dir: PathBuf,
        start: TraceStart,
        direction: TraceDirection,
        limits: TraceRunLimits,
        filters: TraceRunFilters,
    },
}

impl Cli {
    fn parse(args: impl IntoIterator<Item = String>) -> Result<Self, AppError> {
        let mut args = args.into_iter();
        let Some(command_name) = args.next() else {
            return Err(AppError::Usage(usage()));
        };

        if command_name == "-h" || command_name == "--help" {
            return Err(AppError::Usage(usage()));
        }

        let mut project_root: Option<PathBuf> = None;
        let mut compdb: Option<PathBuf> = None;
        let mut suite: Option<PathBuf> = None;
        let mut manifest: Option<PathBuf> = None;
        let mut program_graph_manifest: Option<PathBuf> = None;
        let mut snapshot: Option<PathBuf> = None;
        let mut scip: Option<PathBuf> = None;
        let mut out_dir: Option<PathBuf> = None;
        let mut libclang_path: Option<PathBuf> = None;
        let mut tool_path: Option<PathBuf> = None;
        let mut tool_runner = FlowToolRunner::Native;
        let mut reverse_runner = ReverseCompileRunner::Native;
        let mut compiler_override: Option<String> = None;
        let mut c_compiler: Option<String> = None;
        let mut cxx_compiler: Option<String> = None;
        let mut benchmark_case_ids = Vec::<String>::new();
        let mut wsl_tool_path: Option<String> = None;
        let mut source_only = false;
        let mut emit_audit_jsonl = false;
        let mut emit_keysets = false;
        let mut trace_graph_manifest: Option<PathBuf> = None;
        let mut from_ordinal: Option<usize> = None;
        let mut from_node_id: Option<String> = None;
        let mut direction = TraceDirection::Forward;
        let mut trace_limits = TraceRunLimits::default();
        let mut allow_edge_kinds = Vec::<String>::new();
        let mut output_node_kinds = Vec::<String>::new();
        let mut output_edge_kinds = Vec::<String>::new();
        let mut flow_execution = FlowExecutionOptions::default();

        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--project-root" | "--root" => {
                    project_root = Some(read_path_value(&arg, args.next())?);
                }
                "--compdb" | "--compile-db" => {
                    compdb = Some(read_path_value(&arg, args.next())?);
                }
                "--suite" => {
                    suite = Some(read_path_value(&arg, args.next())?);
                }
                "--snapshot" => {
                    snapshot = Some(read_path_value(&arg, args.next())?);
                }
                "--manifest" => {
                    manifest = Some(read_path_value(&arg, args.next())?);
                }
                "--verified-pipeline-manifest" => {
                    manifest = Some(read_path_value(&arg, args.next())?);
                }
                "--program-graph-manifest" => {
                    program_graph_manifest = Some(read_path_value(&arg, args.next())?);
                }
                "--trace-graph-manifest" => {
                    trace_graph_manifest = Some(read_path_value(&arg, args.next())?);
                }
                "--scip" | "--index" => {
                    scip = Some(read_path_value(&arg, args.next())?);
                }
                "--out" => {
                    out_dir = Some(read_path_value(&arg, args.next())?);
                }
                "--libclang-path" => {
                    libclang_path = Some(read_path_value(&arg, args.next())?);
                }
                "--tool-path" => {
                    tool_path = Some(read_path_value(&arg, args.next())?);
                }
                "--tool-runner" => {
                    tool_runner = read_tool_runner(args.next())?;
                }
                "--runner" => {
                    reverse_runner = read_reverse_runner(args.next())?;
                }
                "--compiler" => {
                    compiler_override = Some(read_string_value(&arg, args.next())?);
                }
                "--cc" => {
                    c_compiler = Some(read_string_value(&arg, args.next())?);
                }
                "--cxx" => {
                    cxx_compiler = Some(read_string_value(&arg, args.next())?);
                }
                "--case" => {
                    benchmark_case_ids.push(read_string_value(&arg, args.next())?);
                }
                "--wsl-tool-path" => {
                    wsl_tool_path = Some(read_string_value(&arg, args.next())?);
                }
                "--shard-size" => {
                    flow_execution.shard_size = Some(read_usize_value(&arg, args.next())?);
                }
                "--jobs" => {
                    flow_execution.jobs = read_usize_value(&arg, args.next())?;
                }
                "--resume" => {
                    flow_execution.resume = true;
                }
                "--source-only" => {
                    source_only = true;
                }
                "--emit-audit-jsonl" => {
                    emit_audit_jsonl = true;
                }
                "--emit-keysets" => {
                    emit_keysets = true;
                }
                "--from-ordinal" => {
                    from_ordinal = Some(read_usize_value(&arg, args.next())?);
                }
                "--from-node-id" => {
                    from_node_id = Some(read_string_value(&arg, args.next())?);
                }
                "--direction" => {
                    direction = read_trace_direction(args.next())?;
                }
                "--max-depth" => {
                    trace_limits.max_depth = read_usize_value(&arg, args.next())?;
                }
                "--max-nodes" => {
                    trace_limits.max_nodes = read_usize_value(&arg, args.next())?;
                }
                "--max-edges" => {
                    trace_limits.max_edges = read_usize_value(&arg, args.next())?;
                }
                "--timeout-ms" => {
                    trace_limits.timeout_ms = read_u64_value(&arg, args.next())?;
                }
                "--allow-edge-kind" => {
                    allow_edge_kinds.push(read_string_value(&arg, args.next())?);
                }
                "--output-node-kind" => {
                    output_node_kinds.push(read_string_value(&arg, args.next())?);
                }
                "--output-edge-kind" => {
                    output_edge_kinds.push(read_string_value(&arg, args.next())?);
                }
                "-h" | "--help" => return Err(AppError::Usage(usage())),
                _ => {
                    if let Some(value) = arg.strip_prefix("--project-root=") {
                        project_root = Some(PathBuf::from(value));
                    } else if let Some(value) = arg.strip_prefix("--root=") {
                        project_root = Some(PathBuf::from(value));
                    } else if let Some(value) = arg.strip_prefix("--compdb=") {
                        compdb = Some(PathBuf::from(value));
                    } else if let Some(value) = arg.strip_prefix("--compile-db=") {
                        compdb = Some(PathBuf::from(value));
                    } else if let Some(value) = arg.strip_prefix("--suite=") {
                        suite = Some(PathBuf::from(value));
                    } else if let Some(value) = arg.strip_prefix("--snapshot=") {
                        snapshot = Some(PathBuf::from(value));
                    } else if let Some(value) = arg.strip_prefix("--manifest=") {
                        manifest = Some(PathBuf::from(value));
                    } else if let Some(value) = arg.strip_prefix("--verified-pipeline-manifest=") {
                        manifest = Some(PathBuf::from(value));
                    } else if let Some(value) = arg.strip_prefix("--program-graph-manifest=") {
                        program_graph_manifest = Some(PathBuf::from(value));
                    } else if let Some(value) = arg.strip_prefix("--trace-graph-manifest=") {
                        trace_graph_manifest = Some(PathBuf::from(value));
                    } else if let Some(value) = arg.strip_prefix("--scip=") {
                        scip = Some(PathBuf::from(value));
                    } else if let Some(value) = arg.strip_prefix("--index=") {
                        scip = Some(PathBuf::from(value));
                    } else if let Some(value) = arg.strip_prefix("--out=") {
                        out_dir = Some(PathBuf::from(value));
                    } else if let Some(value) = arg.strip_prefix("--libclang-path=") {
                        libclang_path = Some(PathBuf::from(value));
                    } else if let Some(value) = arg.strip_prefix("--tool-path=") {
                        tool_path = Some(PathBuf::from(value));
                    } else if let Some(value) = arg.strip_prefix("--tool-runner=") {
                        tool_runner = parse_tool_runner(value)?;
                    } else if let Some(value) = arg.strip_prefix("--runner=") {
                        reverse_runner = parse_reverse_runner(value)?;
                    } else if let Some(value) = arg.strip_prefix("--compiler=") {
                        compiler_override = Some(value.to_string());
                    } else if let Some(value) = arg.strip_prefix("--cc=") {
                        c_compiler = Some(value.to_string());
                    } else if let Some(value) = arg.strip_prefix("--cxx=") {
                        cxx_compiler = Some(value.to_string());
                    } else if let Some(value) = arg.strip_prefix("--case=") {
                        benchmark_case_ids.push(value.to_string());
                    } else if let Some(value) = arg.strip_prefix("--wsl-tool-path=") {
                        wsl_tool_path = Some(value.to_string());
                    } else if let Some(value) = arg.strip_prefix("--shard-size=") {
                        flow_execution.shard_size = Some(parse_usize("--shard-size", value)?);
                    } else if let Some(value) = arg.strip_prefix("--jobs=") {
                        flow_execution.jobs = parse_usize("--jobs", value)?;
                    } else if arg == "--resume=true" {
                        flow_execution.resume = true;
                    } else if arg == "--resume=false" {
                        flow_execution.resume = false;
                    } else if arg == "--emit-audit-jsonl=true" {
                        emit_audit_jsonl = true;
                    } else if arg == "--emit-audit-jsonl=false" {
                        emit_audit_jsonl = false;
                    } else if arg == "--emit-keysets=true" {
                        emit_keysets = true;
                    } else if arg == "--emit-keysets=false" {
                        emit_keysets = false;
                    } else if let Some(value) = arg.strip_prefix("--from-ordinal=") {
                        from_ordinal = Some(parse_usize("--from-ordinal", value)?);
                    } else if let Some(value) = arg.strip_prefix("--from-node-id=") {
                        from_node_id = Some(value.to_string());
                    } else if let Some(value) = arg.strip_prefix("--direction=") {
                        direction = parse_trace_direction(value)?;
                    } else if let Some(value) = arg.strip_prefix("--max-depth=") {
                        trace_limits.max_depth = parse_usize("--max-depth", value)?;
                    } else if let Some(value) = arg.strip_prefix("--max-nodes=") {
                        trace_limits.max_nodes = parse_usize("--max-nodes", value)?;
                    } else if let Some(value) = arg.strip_prefix("--max-edges=") {
                        trace_limits.max_edges = parse_usize("--max-edges", value)?;
                    } else if let Some(value) = arg.strip_prefix("--timeout-ms=") {
                        trace_limits.timeout_ms = parse_u64("--timeout-ms", value)?;
                    } else if let Some(value) = arg.strip_prefix("--allow-edge-kind=") {
                        allow_edge_kinds.push(value.to_string());
                    } else if let Some(value) = arg.strip_prefix("--output-node-kind=") {
                        output_node_kinds.push(value.to_string());
                    } else if let Some(value) = arg.strip_prefix("--output-edge-kind=") {
                        output_edge_kinds.push(value.to_string());
                    } else {
                        return Err(AppError::Usage(format!(
                            "unknown argument: {}\n\n{}",
                            arg,
                            usage()
                        )));
                    }
                }
            }
        }

        let project_root = normalize_path(project_root.unwrap_or(env::current_dir()?));

        let command = match command_name.as_str() {
            "discover" => Command::Discover {
                project_root: project_root.clone(),
                compdb: compdb.map(|path| normalize_path(resolve_cli_path(&project_root, &path))),
            },
            "snapshot" => {
                let compdb = compdb.ok_or_else(|| {
                    AppError::Usage(format!("missing --compdb for snapshot\n\n{}", usage()))
                })?;
                let out_dir = out_dir.ok_or_else(|| {
                    AppError::Usage(format!("missing --out for snapshot\n\n{}", usage()))
                })?;
                Command::Snapshot {
                    project_root: project_root.clone(),
                    compdb: normalize_path(resolve_cli_path(&project_root, &compdb)),
                    out_dir: normalize_path(resolve_cli_path(&project_root, &out_dir)),
                }
            }
            "compare-scip" => {
                let snapshot = snapshot.ok_or_else(|| {
                    AppError::Usage(format!(
                        "missing --snapshot for compare-scip\n\n{}",
                        usage()
                    ))
                })?;
                let scip = scip.ok_or_else(|| {
                    AppError::Usage(format!("missing --scip for compare-scip\n\n{}", usage()))
                })?;
                let out_dir = out_dir.ok_or_else(|| {
                    AppError::Usage(format!("missing --out for compare-scip\n\n{}", usage()))
                })?;
                Command::CompareScip {
                    project_root: project_root.clone(),
                    snapshot: normalize_path(resolve_cli_path(&project_root, &snapshot)),
                    scip: normalize_path(resolve_cli_path(&project_root, &scip)),
                    out_dir: normalize_path(resolve_cli_path(&project_root, &out_dir)),
                }
            }
            "dump-facts" => {
                let compdb = compdb.ok_or_else(|| {
                    AppError::Usage(format!("missing --compdb for dump-facts\n\n{}", usage()))
                })?;
                let out_dir = out_dir.ok_or_else(|| {
                    AppError::Usage(format!("missing --out for dump-facts\n\n{}", usage()))
                })?;
                Command::DumpFacts {
                    project_root: project_root.clone(),
                    compdb: normalize_path(resolve_cli_path(&project_root, &compdb)),
                    out_dir: normalize_path(resolve_cli_path(&project_root, &out_dir)),
                    libclang_path: libclang_path
                        .map(|path| normalize_path(resolve_cli_path(&project_root, &path))),
                    source_only,
                }
            }
            "compare-facts-scip" => {
                let manifest = manifest.ok_or_else(|| {
                    AppError::Usage(format!(
                        "missing --manifest for compare-facts-scip\n\n{}",
                        usage()
                    ))
                })?;
                let scip = scip.ok_or_else(|| {
                    AppError::Usage(format!(
                        "missing --scip for compare-facts-scip\n\n{}",
                        usage()
                    ))
                })?;
                let out_dir = out_dir.ok_or_else(|| {
                    AppError::Usage(format!(
                        "missing --out for compare-facts-scip\n\n{}",
                        usage()
                    ))
                })?;
                Command::CompareFactsScip {
                    manifest: normalize_path(resolve_cli_path(&project_root, &manifest)),
                    scip: normalize_path(resolve_cli_path(&project_root, &scip)),
                    out_dir: normalize_path(resolve_cli_path(&project_root, &out_dir)),
                }
            }
            "validate-flow-benchmark" => {
                let suite = suite.ok_or_else(|| {
                    AppError::Usage(format!(
                        "missing --suite for validate-flow-benchmark\n\n{}",
                        usage()
                    ))
                })?;
                Command::ValidateFlowBenchmark {
                    suite: normalize_path(resolve_cli_path(&project_root, &suite)),
                }
            }
            "run-flow-benchmark" => {
                let suite = suite.ok_or_else(|| {
                    AppError::Usage(format!(
                        "missing --suite for run-flow-benchmark\n\n{}",
                        usage()
                    ))
                })?;
                let out_dir = out_dir.ok_or_else(|| {
                    AppError::Usage(format!(
                        "missing --out for run-flow-benchmark\n\n{}",
                        usage()
                    ))
                })?;
                if tool_runner == FlowToolRunner::Native && tool_path.is_none() {
                    return Err(AppError::Usage(format!(
                        "missing --tool-path for native run-flow-benchmark\n\n{}",
                        usage()
                    )));
                }
                if tool_runner == FlowToolRunner::Wsl && wsl_tool_path.is_none() {
                    return Err(AppError::Usage(format!(
                        "missing --wsl-tool-path for WSL run-flow-benchmark\n\n{}",
                        usage()
                    )));
                }
                Command::RunFlowBenchmark {
                    suite: normalize_path(resolve_cli_path(&project_root, &suite)),
                    out_dir: normalize_path(resolve_cli_path(&project_root, &out_dir)),
                    tool_path: tool_path
                        .map(|path| normalize_path(resolve_cli_path(&project_root, &path))),
                    tool_runner,
                    wsl_tool_path,
                    c_compiler,
                    cxx_compiler,
                    case_ids: benchmark_case_ids,
                    execution: flow_execution,
                }
            }
            "dump-flow-facts" => {
                let compdb = compdb.ok_or_else(|| {
                    AppError::Usage(format!(
                        "missing --compdb for dump-flow-facts\n\n{}",
                        usage()
                    ))
                })?;
                let out_dir = out_dir.ok_or_else(|| {
                    AppError::Usage(format!("missing --out for dump-flow-facts\n\n{}", usage()))
                })?;
                if tool_runner == FlowToolRunner::Native && tool_path.is_none() {
                    return Err(AppError::Usage(format!(
                        "missing --tool-path for native dump-flow-facts\n\n{}",
                        usage()
                    )));
                }
                if tool_runner == FlowToolRunner::Wsl && wsl_tool_path.is_none() {
                    return Err(AppError::Usage(format!(
                        "missing --wsl-tool-path for WSL dump-flow-facts\n\n{}",
                        usage()
                    )));
                }
                Command::DumpFlowFacts {
                    project_root: project_root.clone(),
                    compdb: normalize_path(resolve_cli_path(&project_root, &compdb)),
                    out_dir: normalize_path(resolve_cli_path(&project_root, &out_dir)),
                    tool_path: tool_path
                        .map(|path| normalize_path(resolve_cli_path(&project_root, &path))),
                    tool_runner,
                    wsl_tool_path,
                    execution: flow_execution,
                }
            }
            "verify-compile-graph" => {
                let compdb = compdb.ok_or_else(|| {
                    AppError::Usage(format!(
                        "missing --compdb for verify-compile-graph\n\n{}",
                        usage()
                    ))
                })?;
                let out_dir = out_dir.ok_or_else(|| {
                    AppError::Usage(format!(
                        "missing --out for verify-compile-graph\n\n{}",
                        usage()
                    ))
                })?;
                Command::VerifyCompileGraph {
                    project_root: project_root.clone(),
                    compdb: normalize_path(resolve_cli_path(&project_root, &compdb)),
                    out_dir: normalize_path(resolve_cli_path(&project_root, &out_dir)),
                    runner: reverse_runner,
                    compiler_override,
                }
            }
            "verified-dump-flow-facts" => {
                let compdb = compdb.ok_or_else(|| {
                    AppError::Usage(format!(
                        "missing --compdb for verified-dump-flow-facts\n\n{}",
                        usage()
                    ))
                })?;
                let out_dir = out_dir.ok_or_else(|| {
                    AppError::Usage(format!(
                        "missing --out for verified-dump-flow-facts\n\n{}",
                        usage()
                    ))
                })?;
                if reverse_runner == ReverseCompileRunner::Native && tool_path.is_none() {
                    return Err(AppError::Usage(format!(
                        "missing --tool-path for native verified-dump-flow-facts\n\n{}",
                        usage()
                    )));
                }
                if reverse_runner == ReverseCompileRunner::Wsl && wsl_tool_path.is_none() {
                    return Err(AppError::Usage(format!(
                        "missing --wsl-tool-path for WSL verified-dump-flow-facts\n\n{}",
                        usage()
                    )));
                }
                Command::VerifiedDumpFlowFacts {
                    project_root: project_root.clone(),
                    compdb: normalize_path(resolve_cli_path(&project_root, &compdb)),
                    out_dir: normalize_path(resolve_cli_path(&project_root, &out_dir)),
                    runner: reverse_runner,
                    tool_path: tool_path
                        .map(|path| normalize_path(resolve_cli_path(&project_root, &path))),
                    wsl_tool_path,
                    compiler_override,
                    execution: flow_execution,
                }
            }
            "build-program-graph" => {
                let manifest = manifest.ok_or_else(|| {
                    AppError::Usage(format!(
                        "missing --verified-pipeline-manifest for build-program-graph\n\n{}",
                        usage()
                    ))
                })?;
                let out_dir = out_dir.ok_or_else(|| {
                    AppError::Usage(format!(
                        "missing --out for build-program-graph\n\n{}",
                        usage()
                    ))
                })?;
                Command::BuildProgramGraph {
                    verified_pipeline_manifest: normalize_path(resolve_cli_path(
                        &project_root,
                        &manifest,
                    )),
                    out_dir: normalize_path(resolve_cli_path(&project_root, &out_dir)),
                }
            }
            "build-trace-graph" => {
                if compdb.is_some() {
                    return Err(AppError::Usage(format!(
                        "build-trace-graph does not accept --compdb\n\n{}",
                        usage()
                    )));
                }
                let manifest = program_graph_manifest.or(manifest).ok_or_else(|| {
                    AppError::Usage(format!(
                        "missing --program-graph-manifest for build-trace-graph\n\n{}",
                        usage()
                    ))
                })?;
                let out_dir = out_dir.ok_or_else(|| {
                    AppError::Usage(format!(
                        "missing --out for build-trace-graph\n\n{}",
                        usage()
                    ))
                })?;
                Command::BuildTraceGraph {
                    program_graph_manifest: normalize_path(resolve_cli_path(
                        &project_root,
                        &manifest,
                    )),
                    out_dir: normalize_path(resolve_cli_path(&project_root, &out_dir)),
                    emit_audit_jsonl,
                    emit_keysets,
                }
            }
            "trace-graph" => {
                if compdb.is_some() {
                    return Err(AppError::Usage(format!(
                        "trace-graph does not accept --compdb\n\n{}",
                        usage()
                    )));
                }
                let manifest = trace_graph_manifest.or(manifest).ok_or_else(|| {
                    AppError::Usage(format!(
                        "missing --trace-graph-manifest for trace-graph\n\n{}",
                        usage()
                    ))
                })?;
                let out_dir = out_dir.ok_or_else(|| {
                    AppError::Usage(format!("missing --out for trace-graph\n\n{}", usage()))
                })?;
                if from_ordinal.is_some() && from_node_id.is_some() {
                    return Err(AppError::Usage(format!(
                        "trace-graph accepts only one of --from-ordinal or --from-node-id\n\n{}",
                        usage()
                    )));
                }
                let start = match (from_ordinal, from_node_id) {
                    (Some(ordinal), None) => TraceStart::NodeOrdinal(ordinal),
                    (None, Some(node_id)) => TraceStart::NodeId(node_id),
                    (None, None) => {
                        return Err(AppError::Usage(format!(
                            "missing --from-ordinal or --from-node-id for trace-graph\n\n{}",
                            usage()
                        )));
                    }
                    (Some(_), Some(_)) => unreachable!("handled above"),
                };
                Command::TraceGraph {
                    trace_graph_manifest: normalize_path(resolve_cli_path(
                        &project_root,
                        &manifest,
                    )),
                    out_dir: normalize_path(resolve_cli_path(&project_root, &out_dir)),
                    start,
                    direction,
                    limits: trace_limits,
                    filters: TraceRunFilters {
                        traversal: TraceTraversalFilters {
                            allowed_edge_kinds: non_empty_vec(allow_edge_kinds),
                            allowed_node_kinds: None,
                        },
                        output: TraceOutputFilters {
                            node_kinds: non_empty_vec(output_node_kinds),
                            edge_kinds: non_empty_vec(output_edge_kinds),
                        },
                    },
                }
            }
            _ => {
                return Err(AppError::Usage(format!(
                    "unknown command: {}\n\n{}",
                    command_name,
                    usage()
                )));
            }
        };

        Ok(Self { command })
    }
}

fn read_path_value(flag: &str, value: Option<String>) -> Result<PathBuf, AppError> {
    value
        .map(PathBuf::from)
        .ok_or_else(|| AppError::Usage(format!("missing value for {}\n\n{}", flag, usage())))
}

fn read_string_value(flag: &str, value: Option<String>) -> Result<String, AppError> {
    value.ok_or_else(|| AppError::Usage(format!("missing value for {}\n\n{}", flag, usage())))
}

fn non_empty_vec(values: Vec<String>) -> Option<Vec<String>> {
    (!values.is_empty()).then_some(values)
}

fn read_usize_value(flag: &str, value: Option<String>) -> Result<usize, AppError> {
    let value = value
        .ok_or_else(|| AppError::Usage(format!("missing value for {}\n\n{}", flag, usage())))?;
    parse_usize(flag, &value)
}

fn read_u64_value(flag: &str, value: Option<String>) -> Result<u64, AppError> {
    let value = value
        .ok_or_else(|| AppError::Usage(format!("missing value for {}\n\n{}", flag, usage())))?;
    parse_u64(flag, &value)
}

fn read_tool_runner(value: Option<String>) -> Result<FlowToolRunner, AppError> {
    let value = value.ok_or_else(|| {
        AppError::Usage(format!("missing value for --tool-runner\n\n{}", usage()))
    })?;
    parse_tool_runner(&value)
}

fn read_reverse_runner(value: Option<String>) -> Result<ReverseCompileRunner, AppError> {
    let value = value
        .ok_or_else(|| AppError::Usage(format!("missing value for --runner\n\n{}", usage())))?;
    parse_reverse_runner(&value)
}

fn read_trace_direction(value: Option<String>) -> Result<TraceDirection, AppError> {
    let value = value
        .ok_or_else(|| AppError::Usage(format!("missing value for --direction\n\n{}", usage())))?;
    parse_trace_direction(&value)
}

fn parse_usize(flag: &str, value: &str) -> Result<usize, AppError> {
    value
        .parse::<usize>()
        .map_err(|_| AppError::Usage(format!("invalid value for {flag}: {value}\n\n{}", usage())))
}

fn parse_u64(flag: &str, value: &str) -> Result<u64, AppError> {
    value
        .parse::<u64>()
        .map_err(|_| AppError::Usage(format!("invalid value for {flag}: {value}\n\n{}", usage())))
}

fn parse_tool_runner(value: &str) -> Result<FlowToolRunner, AppError> {
    match value {
        "native" => Ok(FlowToolRunner::Native),
        "wsl" => Ok(FlowToolRunner::Wsl),
        _ => Err(AppError::Usage(format!(
            "unknown --tool-runner value: {}\n\n{}",
            value,
            usage()
        ))),
    }
}

fn parse_reverse_runner(value: &str) -> Result<ReverseCompileRunner, AppError> {
    match value {
        "native" => Ok(ReverseCompileRunner::Native),
        "wsl" => Ok(ReverseCompileRunner::Wsl),
        _ => Err(AppError::Usage(format!(
            "unknown --runner value: {}\n\n{}",
            value,
            usage()
        ))),
    }
}

fn parse_trace_direction(value: &str) -> Result<TraceDirection, AppError> {
    match value {
        "forward" => Ok(TraceDirection::Forward),
        "backward" => Ok(TraceDirection::Backward),
        _ => Err(AppError::Usage(format!(
            "unknown --direction value: {}\n\n{}",
            value,
            usage()
        ))),
    }
}

fn resolve_cli_path(root: &Path, value: &Path) -> PathBuf {
    if value.is_absolute() {
        value.to_path_buf()
    } else {
        root.join(value)
    }
}

fn usage() -> String {
    "usage:\n  compiler-graph-lab discover --project-root PATH [--compdb PATH]\n  compiler-graph-lab snapshot --project-root PATH --compdb PATH --out PATH\n  compiler-graph-lab compare-scip --project-root PATH --snapshot PATH --scip PATH --out PATH\n  compiler-graph-lab dump-facts --project-root PATH --compdb PATH --out PATH [--libclang-path PATH] [--source-only]\n  compiler-graph-lab compare-facts-scip --project-root PATH --manifest PATH --scip PATH --out PATH\n  compiler-graph-lab validate-flow-benchmark --suite PATH\n  compiler-graph-lab run-flow-benchmark --suite PATH --out PATH --tool-runner native --tool-path PATH [--cc NAME] [--cxx NAME] [--case ID ...] [--shard-size N --jobs N --resume]\n  compiler-graph-lab run-flow-benchmark --suite PATH --out PATH --tool-runner wsl --wsl-tool-path PATH [--cc NAME] [--cxx NAME] [--case ID ...] [--shard-size N --jobs N --resume]\n  compiler-graph-lab dump-flow-facts --project-root PATH --compdb PATH --out PATH --tool-path PATH [--shard-size N --jobs N --resume]\n  compiler-graph-lab dump-flow-facts --project-root PATH --compdb PATH --out PATH --tool-runner wsl --wsl-tool-path PATH [--shard-size N --jobs N --resume]\n  compiler-graph-lab verify-compile-graph --project-root PATH --compdb PATH --out PATH [--runner native|wsl] [--compiler PATH]\n  compiler-graph-lab verified-dump-flow-facts --project-root PATH --compdb PATH --out PATH --runner native --tool-path PATH [--shard-size N --jobs N --resume]\n  compiler-graph-lab verified-dump-flow-facts --project-root PATH --compdb PATH --out PATH --runner wsl --wsl-tool-path PATH [--shard-size N --jobs N --resume]\n  compiler-graph-lab build-program-graph --verified-pipeline-manifest PATH --out PATH\n  compiler-graph-lab build-trace-graph --program-graph-manifest PATH --out PATH [--emit-audit-jsonl] [--emit-keysets]\n  compiler-graph-lab trace-graph --trace-graph-manifest PATH (--from-ordinal N | --from-node-id ID) --direction forward|backward --out PATH [--max-depth N] [--max-nodes N] [--max-edges N] [--timeout-ms N] [--allow-edge-kind KIND ...] [--output-node-kind KIND ...] [--output-edge-kind KIND ...]".to_string()
}

#[derive(Debug)]
enum AppError {
    Usage(String),
    Io(std::io::Error),
    Json(serde_json::Error),
    CompileDb(CompileDbError),
    ScipCompare(ScipCompareError),
    Report(ReportError),
    CompilerFacts(CompilerFactError),
    FactsScipCompare(FactsScipCompareError),
    FlowBenchmark(FlowBenchmarkError),
    FlowBenchmarkMismatch(PathBuf),
    FlowBenchmarkUnscorable(PathBuf),
    FlowFacts(FlowFactError),
    ReverseCompile(ReverseCompileError),
    VerifiedFlow(VerifiedFlowError),
    ProgramGraph(ProgramGraphError),
    TraceGraph(TraceGraphError),
    TraceRun(TraceRunError),
}

impl AppError {
    fn exit_code(&self) -> i32 {
        match self {
            AppError::Usage(_) => 2,
            AppError::FlowBenchmarkMismatch(_) => 3,
            AppError::FlowBenchmarkUnscorable(_) => 4,
            AppError::Io(_)
            | AppError::Json(_)
            | AppError::CompileDb(_)
            | AppError::ScipCompare(_)
            | AppError::Report(_)
            | AppError::CompilerFacts(_)
            | AppError::FactsScipCompare(_)
            | AppError::FlowBenchmark(_)
            | AppError::FlowFacts(_)
            | AppError::ReverseCompile(_) => 1,
            AppError::VerifiedFlow(source) => source.exit_code(),
            AppError::ProgramGraph(source) => source.exit_code(),
            AppError::TraceGraph(source) => source.exit_code(),
            AppError::TraceRun(source) => source.exit_code(),
        }
    }
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AppError::Usage(message) => f.write_str(message),
            AppError::Io(source) => write!(f, "I/O error: {}", source),
            AppError::Json(source) => write!(f, "JSON error: {}", source),
            AppError::CompileDb(source) => write!(f, "{}", source),
            AppError::ScipCompare(source) => write!(f, "{}", source),
            AppError::Report(source) => write!(f, "{}", source),
            AppError::CompilerFacts(source) => write!(f, "{}", source),
            AppError::FactsScipCompare(source) => write!(f, "{}", source),
            AppError::FlowBenchmark(source) => write!(f, "{}", source),
            AppError::FlowBenchmarkMismatch(path) => write!(
                f,
                "flow benchmark core adjusted gate failed; report: {}",
                path.display()
            ),
            AppError::FlowBenchmarkUnscorable(path) => write!(
                f,
                "flow benchmark contains unscorable cases; report: {}",
                path.display()
            ),
            AppError::FlowFacts(source) => write!(f, "{}", source),
            AppError::ReverseCompile(source) => write!(f, "{}", source),
            AppError::VerifiedFlow(source) => write!(f, "{}", source),
            AppError::ProgramGraph(source) => write!(f, "{}", source),
            AppError::TraceGraph(source) => write!(f, "{}", source),
            AppError::TraceRun(source) => write!(f, "{}", source),
        }
    }
}

impl Error for AppError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            AppError::Usage(_) => None,
            AppError::Io(source) => Some(source),
            AppError::Json(source) => Some(source),
            AppError::CompileDb(source) => Some(source),
            AppError::ScipCompare(source) => Some(source),
            AppError::Report(source) => Some(source),
            AppError::CompilerFacts(source) => Some(source),
            AppError::FactsScipCompare(source) => Some(source),
            AppError::FlowBenchmark(source) => Some(source),
            AppError::FlowBenchmarkMismatch(_) | AppError::FlowBenchmarkUnscorable(_) => None,
            AppError::FlowFacts(source) => Some(source),
            AppError::ReverseCompile(source) => Some(source),
            AppError::VerifiedFlow(source) => Some(source),
            AppError::ProgramGraph(source) => Some(source),
            AppError::TraceGraph(source) => Some(source),
            AppError::TraceRun(source) => Some(source),
        }
    }
}

impl From<std::io::Error> for AppError {
    fn from(source: std::io::Error) -> Self {
        Self::Io(source)
    }
}

impl From<serde_json::Error> for AppError {
    fn from(source: serde_json::Error) -> Self {
        Self::Json(source)
    }
}

impl From<CompileDbError> for AppError {
    fn from(source: CompileDbError) -> Self {
        Self::CompileDb(source)
    }
}

impl From<ScipCompareError> for AppError {
    fn from(source: ScipCompareError) -> Self {
        Self::ScipCompare(source)
    }
}

impl From<ReportError> for AppError {
    fn from(source: ReportError) -> Self {
        Self::Report(source)
    }
}

impl From<CompilerFactError> for AppError {
    fn from(source: CompilerFactError) -> Self {
        Self::CompilerFacts(source)
    }
}

impl From<FactsScipCompareError> for AppError {
    fn from(source: FactsScipCompareError) -> Self {
        Self::FactsScipCompare(source)
    }
}

impl From<FlowBenchmarkError> for AppError {
    fn from(source: FlowBenchmarkError) -> Self {
        Self::FlowBenchmark(source)
    }
}

impl From<FlowFactError> for AppError {
    fn from(source: FlowFactError) -> Self {
        Self::FlowFacts(source)
    }
}

impl From<ReverseCompileError> for AppError {
    fn from(source: ReverseCompileError) -> Self {
        Self::ReverseCompile(source)
    }
}

impl From<VerifiedFlowError> for AppError {
    fn from(source: VerifiedFlowError) -> Self {
        Self::VerifiedFlow(source)
    }
}

impl From<ProgramGraphError> for AppError {
    fn from(source: ProgramGraphError) -> Self {
        Self::ProgramGraph(source)
    }
}

impl From<TraceGraphError> for AppError {
    fn from(source: TraceGraphError) -> Self {
        Self::TraceGraph(source)
    }
}

impl From<TraceRunError> for AppError {
    fn from(source: TraceRunError) -> Self {
        Self::TraceRun(source)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_trace_graph_rejects_compdb_argument() {
        let error = Cli::parse([
            "build-trace-graph".to_string(),
            "--program-graph-manifest".to_string(),
            "program_graph_manifest.json".to_string(),
            "--compdb".to_string(),
            "compile_commands.json".to_string(),
            "--out".to_string(),
            "trace".to_string(),
        ])
        .unwrap_err();

        let AppError::Usage(message) = error else {
            panic!("expected usage error");
        };
        assert!(message.contains("does not accept --compdb"));
    }

    #[test]
    fn build_trace_graph_parses_emit_keysets_flags() {
        let cli = Cli::parse([
            "build-trace-graph".to_string(),
            "--program-graph-manifest".to_string(),
            "program_graph_manifest.json".to_string(),
            "--out".to_string(),
            "trace".to_string(),
            "--emit-keysets".to_string(),
        ])
        .unwrap();
        let Command::BuildTraceGraph {
            emit_keysets,
            emit_audit_jsonl,
            ..
        } = cli.command
        else {
            panic!("expected build-trace-graph command");
        };
        assert!(emit_keysets);
        assert!(!emit_audit_jsonl);

        let cli = Cli::parse([
            "build-trace-graph".to_string(),
            "--program-graph-manifest=program_graph_manifest.json".to_string(),
            "--out=trace".to_string(),
            "--emit-keysets=true".to_string(),
            "--emit-keysets=false".to_string(),
        ])
        .unwrap();
        let Command::BuildTraceGraph { emit_keysets, .. } = cli.command else {
            panic!("expected build-trace-graph command");
        };
        assert!(!emit_keysets);
    }

    #[test]
    fn trace_graph_rejects_compdb_and_conflicting_start_options() {
        let error = Cli::parse([
            "trace-graph".to_string(),
            "--trace-graph-manifest".to_string(),
            "trace_graph_manifest.json".to_string(),
            "--from-ordinal".to_string(),
            "0".to_string(),
            "--direction".to_string(),
            "forward".to_string(),
            "--compdb".to_string(),
            "compile_commands.json".to_string(),
            "--out".to_string(),
            "trace-run".to_string(),
        ])
        .unwrap_err();
        let AppError::Usage(message) = error else {
            panic!("expected usage error");
        };
        assert!(message.contains("does not accept --compdb"));

        let error = Cli::parse([
            "trace-graph".to_string(),
            "--trace-graph-manifest".to_string(),
            "trace_graph_manifest.json".to_string(),
            "--from-ordinal".to_string(),
            "0".to_string(),
            "--from-node-id".to_string(),
            "occurrence:0".to_string(),
            "--direction".to_string(),
            "forward".to_string(),
            "--out".to_string(),
            "trace-run".to_string(),
        ])
        .unwrap_err();
        let AppError::Usage(message) = error else {
            panic!("expected usage error");
        };
        assert!(message.contains("only one of --from-ordinal or --from-node-id"));
    }

    #[test]
    fn trace_graph_parses_trace_limits() {
        let cli = Cli::parse([
            "trace-graph".to_string(),
            "--trace-graph-manifest=trace_graph_manifest.json".to_string(),
            "--from-ordinal=7".to_string(),
            "--direction=backward".to_string(),
            "--max-depth=4".to_string(),
            "--max-nodes=5".to_string(),
            "--max-edges=6".to_string(),
            "--timeout-ms=7".to_string(),
            "--out=trace-run".to_string(),
        ])
        .unwrap();
        let Command::TraceGraph {
            start,
            direction,
            limits,
            ..
        } = cli.command
        else {
            panic!("expected trace-graph command");
        };
        assert_eq!(start, TraceStart::NodeOrdinal(7));
        assert_eq!(direction, TraceDirection::Backward);
        assert_eq!(limits.max_depth, 4);
        assert_eq!(limits.max_nodes, 5);
        assert_eq!(limits.max_edges, 6);
        assert_eq!(limits.timeout_ms, 7);
    }

    #[test]
    fn trace_graph_parses_from_node_id() {
        let cli = Cli::parse([
            "trace-graph".to_string(),
            "--trace-graph-manifest=trace_graph_manifest.json".to_string(),
            "--from-node-id=occurrence:0".to_string(),
            "--direction=forward".to_string(),
            "--out=trace-run".to_string(),
        ])
        .unwrap();
        let Command::TraceGraph {
            start, direction, ..
        } = cli.command
        else {
            panic!("expected trace-graph command");
        };
        assert_eq!(start, TraceStart::NodeId("occurrence:0".to_string()));
        assert_eq!(direction, TraceDirection::Forward);
    }

    #[test]
    fn trace_graph_parses_trace_filters() {
        let cli = Cli::parse([
            "trace-graph".to_string(),
            "--trace-graph-manifest=trace_graph_manifest.json".to_string(),
            "--from-node-id=occurrence:0".to_string(),
            "--direction=forward".to_string(),
            "--allow-edge-kind".to_string(),
            "flow".to_string(),
            "--allow-edge-kind=call_argument".to_string(),
            "--output-node-kind=occurrence".to_string(),
            "--output-edge-kind".to_string(),
            "flow".to_string(),
            "--out=trace-run".to_string(),
        ])
        .unwrap();
        let Command::TraceGraph { filters, .. } = cli.command else {
            panic!("expected trace-graph command");
        };
        assert_eq!(
            filters.traversal.allowed_edge_kinds.as_deref(),
            Some(&["flow".to_string(), "call_argument".to_string()][..])
        );
        assert_eq!(
            filters.output.node_kinds.as_deref(),
            Some(&["occurrence".to_string()][..])
        );
        assert_eq!(
            filters.output.edge_kinds.as_deref(),
            Some(&["flow".to_string()][..])
        );
    }

    #[test]
    fn validate_flow_benchmark_parses_suite() {
        let cli = Cli::parse([
            "validate-flow-benchmark".to_string(),
            "--suite=benchmarks/flow-correctness/suite.json".to_string(),
        ])
        .unwrap();
        let Command::ValidateFlowBenchmark { suite } = cli.command else {
            panic!("expected validate-flow-benchmark command");
        };
        assert!(suite.ends_with("benchmarks/flow-correctness/suite.json"));
    }

    #[test]
    fn run_flow_benchmark_parses_runner_compilers_and_cases() {
        let cli = Cli::parse([
            "run-flow-benchmark".to_string(),
            "--suite=benchmarks/flow-correctness/suite.json".to_string(),
            "--out=target/benchmark".to_string(),
            "--tool-runner=wsl".to_string(),
            "--wsl-tool-path=/tmp/clang-flow-dump".to_string(),
            "--cc=clang-15".to_string(),
            "--cxx=clang++-15".to_string(),
            "--case=local-sequence-kill".to_string(),
        ])
        .unwrap();
        let Command::RunFlowBenchmark {
            tool_runner,
            c_compiler,
            cxx_compiler,
            case_ids,
            ..
        } = cli.command
        else {
            panic!("expected run-flow-benchmark command");
        };
        assert_eq!(tool_runner, FlowToolRunner::Wsl);
        assert_eq!(c_compiler.as_deref(), Some("clang-15"));
        assert_eq!(cxx_compiler.as_deref(), Some("clang++-15"));
        assert_eq!(case_ids, ["local-sequence-kill"]);
    }

    #[test]
    fn run_flow_benchmark_requires_runner_tool() {
        let error = Cli::parse([
            "run-flow-benchmark".to_string(),
            "--suite=benchmarks/flow-correctness/suite.json".to_string(),
            "--out=target/benchmark".to_string(),
            "--tool-runner=wsl".to_string(),
        ])
        .unwrap_err();
        let AppError::Usage(message) = error else {
            panic!("expected usage error");
        };
        assert!(message.contains("missing --wsl-tool-path"));
    }
}
