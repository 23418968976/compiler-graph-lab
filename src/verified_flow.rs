use crate::flow_facts::{
    dump_flow_facts_with_options, FlowExecutionOptions, FlowFactError, FlowManifest,
    FlowOutputPaths, FlowToolRunner,
};
use crate::reverse_compile::{
    verify_compile_graph, ReverseCompileError, ReverseCompileOutputPaths, ReverseCompileReport,
    ReverseCompileRequest, ReverseCompileRun, ReverseCompileRunStatus, ReverseCompileRunner,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

pub const VERIFIED_FLOW_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedFlowRequest {
    pub project_root: PathBuf,
    pub compile_db_path: PathBuf,
    pub out_dir: PathBuf,
    pub runner: ReverseCompileRunner,
    pub tool_path: Option<PathBuf>,
    pub wsl_tool_path: Option<String>,
    pub compiler_override: Option<String>,
    pub flow_execution: FlowExecutionOptions,
}

impl VerifiedFlowRequest {
    pub fn for_wsl(
        project_root: impl Into<PathBuf>,
        compile_db_path: impl Into<PathBuf>,
        out_dir: impl Into<PathBuf>,
        wsl_tool_path: impl Into<String>,
    ) -> Self {
        Self {
            project_root: project_root.into(),
            compile_db_path: compile_db_path.into(),
            out_dir: out_dir.into(),
            runner: ReverseCompileRunner::Wsl,
            tool_path: None,
            wsl_tool_path: Some(wsl_tool_path.into()),
            compiler_override: None,
            flow_execution: FlowExecutionOptions::default(),
        }
    }

    pub fn with_compiler_override(mut self, compiler_override: impl Into<String>) -> Self {
        self.compiler_override = Some(compiler_override.into());
        self
    }

    pub fn with_flow_execution(mut self, flow_execution: FlowExecutionOptions) -> Self {
        self.flow_execution = flow_execution;
        self
    }
}

pub fn run_verified_dump_flow_facts(
    request: &VerifiedFlowRequest,
) -> Result<VerifiedFlowOutput, VerifiedFlowError> {
    let outputs = VerifiedFlowOutputPaths::under(&request.out_dir);
    fs::create_dir_all(&request.out_dir).map_err(|source| VerifiedFlowError::Io {
        path: request.out_dir.clone(),
        source,
    })?;
    fs::create_dir_all(&outputs.verify_dir).map_err(|source| VerifiedFlowError::Io {
        path: outputs.verify_dir.clone(),
        source,
    })?;
    fs::create_dir_all(&outputs.flow_dir).map_err(|source| VerifiedFlowError::Io {
        path: outputs.flow_dir.clone(),
        source,
    })?;

    let verify_output = match verify_compile_graph(&ReverseCompileRequest {
        project_root: request.project_root.clone(),
        compile_db_path: request.compile_db_path.clone(),
        out_dir: outputs.verify_dir.clone(),
        runner: request.runner,
        compiler_override: request.compiler_override.clone(),
    }) {
        Ok(output) => output,
        Err(error) => {
            let manifest = failed_pipeline_manifest(
                request,
                &outputs,
                "verify_failed",
                &format!("verify command failed: {error}"),
                None,
                None,
            );
            write_pipeline_manifest(&outputs.pipeline_manifest, &manifest)?;
            return Err(VerifiedFlowError::ReverseCompile(error));
        }
    };

    if let Err(error) = check_verification_gate(&verify_output.report) {
        let manifest = failed_pipeline_manifest(
            request,
            &outputs,
            "verification_gate_failed",
            &error.message,
            Some((&verify_output.report, &verify_output.outputs)),
            None,
        );
        write_pipeline_manifest(&outputs.pipeline_manifest, &manifest)?;
        return Err(VerifiedFlowError::Gate(error));
    }

    let verified_plan = build_verified_tu_plan(&verify_output.report);
    write_json_pretty(&outputs.verified_tu_plan, &verified_plan)?;
    write_json_pretty(
        &outputs.verified_compile_commands,
        &verified_compile_commands(&verified_plan),
    )?;

    let flow_output = match dump_flow_facts_with_options(
        &crate::flow_facts::FlowFactDumpRequest {
            project_root: request.project_root.clone(),
            compile_db_path: outputs.verified_compile_commands.clone(),
            out_dir: outputs.flow_dir.clone(),
            tool_runner: flow_runner_from_reverse_runner(request.runner),
            tool_path: request.tool_path.clone(),
            wsl_tool_path: request.wsl_tool_path.clone(),
        },
        &request.flow_execution,
    ) {
        Ok(output) => output,
        Err(error) => {
            let manifest = failed_pipeline_manifest(
                request,
                &outputs,
                "flow_dump_failed",
                &format!("flow dump command failed: {error}"),
                Some((&verify_output.report, &verify_output.outputs)),
                None,
            );
            write_pipeline_manifest(&outputs.pipeline_manifest, &manifest)?;
            return Err(VerifiedFlowError::FlowFacts(error));
        }
    };

    let flow_summary = summarize_flow_quality(&flow_output.manifest, &flow_output.outputs)?;
    if let Err(error) = check_flow_quality_gate(&flow_summary) {
        let manifest = failed_pipeline_manifest(
            request,
            &outputs,
            "flow_quality_gate_failed",
            &error.message,
            Some((&verify_output.report, &verify_output.outputs)),
            Some(flow_summary),
        );
        write_pipeline_manifest(&outputs.pipeline_manifest, &manifest)?;
        return Err(VerifiedFlowError::Gate(error));
    }

    let manifest = succeeded_pipeline_manifest(
        request,
        &outputs,
        &verify_output.report,
        &verify_output.outputs,
        flow_summary,
    );
    write_pipeline_manifest(&outputs.pipeline_manifest, &manifest)?;

    Ok(VerifiedFlowOutput { manifest, outputs })
}

pub fn check_verification_gate(report: &ReverseCompileReport) -> Result<(), VerifiedFlowGateError> {
    if report.translation_unit_count == 0 {
        return Err(VerifiedFlowGateError::new(
            VerifiedFlowExitCode::AssuranceGateFailed,
            "verification report has no translation units",
        ));
    }
    for level in [
        "L0 compile_db_well_formed",
        "L1 command_sanitized",
        "L2 syntax_semantic_valid",
    ] {
        if !report.assurance_levels.iter().any(|actual| actual == level) {
            return Err(VerifiedFlowGateError::new(
                VerifiedFlowExitCode::AssuranceGateFailed,
                format!("verification report is missing assurance level `{level}`"),
            ));
        }
    }
    if report.failed_count != 0 {
        return Err(VerifiedFlowGateError::new(
            VerifiedFlowExitCode::VerifyFailedCount,
            format!("verification failed_count is {}", report.failed_count),
        ));
    }
    if report.skipped_count != 0 {
        return Err(VerifiedFlowGateError::new(
            VerifiedFlowExitCode::VerifySkippedCount,
            format!("verification skipped_count is {}", report.skipped_count),
        ));
    }
    if !report.diagnostics.is_empty() {
        return Err(VerifiedFlowGateError::new(
            VerifiedFlowExitCode::VerifyDiagnostics,
            format!(
                "verification diagnostics count is {}",
                report.diagnostics.len()
            ),
        ));
    }
    for run in &report.runs {
        check_verified_run(run)?;
    }
    Ok(())
}

fn check_verified_run(run: &ReverseCompileRun) -> Result<(), VerifiedFlowGateError> {
    if run.status != ReverseCompileRunStatus::Succeeded {
        return Err(VerifiedFlowGateError::new(
            VerifiedFlowExitCode::AssuranceGateFailed,
            format!(
                "translation unit `{}` status is {:?}",
                run.translation_unit, run.status
            ),
        ));
    }
    if !run.trusted_compiler {
        return Err(VerifiedFlowGateError::new(
            VerifiedFlowExitCode::UntrustedCompiler,
            format!(
                "translation unit `{}` used untrusted compiler",
                run.translation_unit
            ),
        ));
    }
    if run.source_exists != Some(true) {
        return Err(VerifiedFlowGateError::new(
            VerifiedFlowExitCode::AssuranceGateFailed,
            format!(
                "translation unit `{}` source_exists is {:?}",
                run.translation_unit, run.source_exists
            ),
        ));
    }
    if run.working_dir_exists != Some(true) {
        return Err(VerifiedFlowGateError::new(
            VerifiedFlowExitCode::AssuranceGateFailed,
            format!(
                "translation unit `{}` working_dir_exists is {:?}",
                run.translation_unit, run.working_dir_exists
            ),
        ));
    }
    if run.sanitized_arg_count == 0 {
        return Err(VerifiedFlowGateError::new(
            VerifiedFlowExitCode::AssuranceGateFailed,
            format!(
                "translation unit `{}` has no sanitized args",
                run.translation_unit
            ),
        ));
    }
    if let Some(reason) = &run.skip_reason {
        return Err(VerifiedFlowGateError::new(
            VerifiedFlowExitCode::AssuranceGateFailed,
            format!(
                "translation unit `{}` has skip reason `{reason}`",
                run.translation_unit
            ),
        ));
    }
    if run.exit_code != Some(0) {
        return Err(VerifiedFlowGateError::new(
            VerifiedFlowExitCode::AssuranceGateFailed,
            format!(
                "translation unit `{}` exit_code is {:?}",
                run.translation_unit, run.exit_code
            ),
        ));
    }
    Ok(())
}

fn build_verified_tu_plan(report: &ReverseCompileReport) -> VerifiedTuPlan {
    VerifiedTuPlan {
        schema_version: VERIFIED_FLOW_SCHEMA_VERSION,
        project_root: report.project_root.clone(),
        raw_compile_db_path: report.compile_db_path.clone(),
        runner: report.runner,
        translation_units: report
            .runs
            .iter()
            .map(|run| VerifiedTranslationUnit {
                index: run.translation_unit_index,
                file: run.translation_unit.clone(),
                working_dir: run.working_dir.clone(),
                compiler: run.compiler.clone(),
                compiler_kind: run.compiler_kind.clone(),
                compiler_wrapper: run.compiler_wrapper.clone(),
                trusted_compiler: run.trusted_compiler,
                frontend_args: frontend_args_from_verification_args(&run.arguments),
                verification_args: run.arguments.clone(),
                flow_dump_args: frontend_args_from_verification_args(&run.arguments),
                removed_flags: run.removed_flags.clone(),
                response_files: run.response_files.clone(),
                source_exists: run.source_exists,
                working_dir_exists: run.working_dir_exists,
            })
            .collect(),
    }
}

fn frontend_args_from_verification_args(arguments: &[String]) -> Vec<String> {
    arguments
        .iter()
        .filter(|arg| {
            let lower = arg.to_ascii_lowercase();
            arg.as_str() != "-fsyntax-only" && lower != "/zs"
        })
        .cloned()
        .collect()
}

fn verified_compile_commands(plan: &VerifiedTuPlan) -> Vec<VerifiedCompileCommand> {
    plan.translation_units
        .iter()
        .map(|unit| {
            let mut arguments = Vec::with_capacity(unit.flow_dump_args.len() + 1);
            arguments.push(unit.compiler.clone());
            arguments.extend(unit.flow_dump_args.clone());
            VerifiedCompileCommand {
                directory: unit.working_dir.clone(),
                file: unit.file.clone(),
                arguments,
            }
        })
        .collect()
}

fn flow_runner_from_reverse_runner(runner: ReverseCompileRunner) -> FlowToolRunner {
    match runner {
        ReverseCompileRunner::Native => FlowToolRunner::Native,
        ReverseCompileRunner::Wsl => FlowToolRunner::Wsl,
    }
}

fn check_flow_quality_gate(summary: &FlowQualitySummary) -> Result<(), VerifiedFlowGateError> {
    if summary.failed_translation_unit_count != 0 {
        return Err(VerifiedFlowGateError::new(
            VerifiedFlowExitCode::FlowQualityGateFailed,
            format!(
                "flow failed_translation_unit_count is {}",
                summary.failed_translation_unit_count
            ),
        ));
    }
    if summary.diagnostic_count != 0 || summary.diagnostics_jsonl_count != 0 {
        return Err(VerifiedFlowGateError::new(
            VerifiedFlowExitCode::FlowDiagnostics,
            format!(
                "flow diagnostics are manifest={} jsonl={}",
                summary.diagnostic_count, summary.diagnostics_jsonl_count
            ),
        ));
    }
    if summary.def_use_edge_count != summary.def_use_jsonl_count {
        return Err(VerifiedFlowGateError::new(
            VerifiedFlowExitCode::FlowQualityGateFailed,
            format!(
                "flow def_use edge count mismatch: manifest={} jsonl={}",
                summary.def_use_edge_count, summary.def_use_jsonl_count
            ),
        ));
    }
    if summary.abstract_location_count != summary.abstract_location_jsonl_count {
        return Err(VerifiedFlowGateError::new(
            VerifiedFlowExitCode::FlowQualityGateFailed,
            format!(
                "flow abstract location count mismatch: manifest={} jsonl={}",
                summary.abstract_location_count, summary.abstract_location_jsonl_count
            ),
        ));
    }
    if summary.function_summary_constraint_count != summary.function_summary_constraint_jsonl_count
        || summary.function_summary_count != summary.function_summary_jsonl_count
    {
        return Err(VerifiedFlowGateError::new(
            VerifiedFlowExitCode::FlowQualityGateFailed,
            format!(
                "function summary count mismatch: constraints manifest={} jsonl={}, summaries manifest={} jsonl={}",
                summary.function_summary_constraint_count,
                summary.function_summary_constraint_jsonl_count,
                summary.function_summary_count,
                summary.function_summary_jsonl_count
            ),
        ));
    }
    if summary.call_binding_count != summary.call_binding_jsonl_count {
        return Err(VerifiedFlowGateError::new(
            VerifiedFlowExitCode::FlowQualityGateFailed,
            format!(
                "call binding count mismatch: manifest={} jsonl={}",
                summary.call_binding_count, summary.call_binding_jsonl_count
            ),
        ));
    }
    if summary.function_count == 0
        || summary.cfg_block_count == 0
        || summary.cfg_edge_count == 0
        || summary.cfg_element_count == 0
        || summary.flow_edge_count == 0
    {
        return Err(VerifiedFlowGateError::new(
            VerifiedFlowExitCode::FlowQualityGateFailed,
            "flow facts are missing required non-empty fact files",
        ));
    }
    if summary.synthetic_cfg_count != 0 {
        return Err(VerifiedFlowGateError::new(
            VerifiedFlowExitCode::SyntheticCfgFound,
            format!(
                "synthetic CFG facts count is {}",
                summary.synthetic_cfg_count
            ),
        ));
    }
    if summary.flow_edge_null_cfg_binding_count != 0 {
        return Err(VerifiedFlowGateError::new(
            VerifiedFlowExitCode::FlowEdgeNullCfgBinding,
            format!(
                "flow edges missing cfg binding count is {}",
                summary.flow_edge_null_cfg_binding_count
            ),
        ));
    }
    if summary.flow_edge_missing_tu_id_count != 0 {
        return Err(VerifiedFlowGateError::new(
            VerifiedFlowExitCode::FlowQualityGateFailed,
            format!(
                "flow edges missing tu_id count is {}",
                summary.flow_edge_missing_tu_id_count
            ),
        ));
    }
    if summary.flow_edge_missing_evidence_count != 0 {
        return Err(VerifiedFlowGateError::new(
            VerifiedFlowExitCode::FlowQualityGateFailed,
            format!(
                "flow edges missing evidence count is {}",
                summary.flow_edge_missing_evidence_count
            ),
        ));
    }
    if summary.cfg_element_missing_block_count != 0 {
        return Err(VerifiedFlowGateError::new(
            VerifiedFlowExitCode::FlowQualityGateFailed,
            format!(
                "CFG elements referencing missing blocks count is {}",
                summary.cfg_element_missing_block_count
            ),
        ));
    }
    Ok(())
}

fn summarize_flow_quality(
    manifest: &FlowManifest,
    outputs: &FlowOutputPaths,
) -> Result<FlowQualitySummary, VerifiedFlowError> {
    let cfg_blocks = read_jsonl_values(&outputs.cfg_blocks)?;
    let cfg_edges = read_jsonl_values(&outputs.cfg_edges)?;
    let cfg_elements = read_jsonl_values(&outputs.cfg_elements)?;
    let flow_edges = read_jsonl_values(&outputs.flow_edges)?;
    let abstract_locations = read_jsonl_values(&outputs.abstract_locations)?;
    let function_summary_constraints = read_jsonl_values(&outputs.function_summary_constraints)?;
    let function_summaries = read_jsonl_values(&outputs.function_summaries)?;
    let call_bindings = read_jsonl_values(&outputs.call_bindings)?;
    let diagnostics_jsonl = read_jsonl_values(&outputs.diagnostics)?;

    let block_ids = cfg_blocks
        .iter()
        .filter_map(|value| value.get("block_id").and_then(Value::as_str))
        .map(str::to_string)
        .collect::<BTreeSet<_>>();

    let synthetic_cfg_count = cfg_blocks
        .iter()
        .chain(cfg_edges.iter())
        .filter(|value| value.get("synthetic").and_then(Value::as_bool) == Some(true))
        .count();
    let def_use_jsonl_count = flow_edges
        .iter()
        .filter(|value| value.get("kind").and_then(Value::as_str) == Some("def_use"))
        .count();
    let flow_edge_null_cfg_binding_count = flow_edges
        .iter()
        .filter(|value| {
            value.get("cfg_block_id").and_then(Value::as_str).is_none()
                || value
                    .get("cfg_element_id")
                    .and_then(Value::as_str)
                    .is_none()
        })
        .count();
    let flow_edge_missing_tu_id_count = flow_edges
        .iter()
        .filter(|value| value.get("tu_id").and_then(Value::as_u64).is_none())
        .count();
    let flow_edge_missing_evidence_count = flow_edges
        .iter()
        .filter(|value| {
            value.get("evidence_range").is_none()
                && value.get("evidence_path").is_none()
                && value.get("confidence").and_then(Value::as_str).is_none()
        })
        .count();
    let cfg_element_missing_block_count = cfg_elements
        .iter()
        .filter(|value| {
            value
                .get("block_id")
                .and_then(Value::as_str)
                .is_none_or(|block_id| !block_ids.contains(block_id))
        })
        .count();

    Ok(FlowQualitySummary {
        manifest_path: outputs.manifest.clone(),
        functions_path: outputs.functions.clone(),
        cfg_blocks_path: outputs.cfg_blocks.clone(),
        cfg_edges_path: outputs.cfg_edges.clone(),
        cfg_elements_path: outputs.cfg_elements.clone(),
        flow_edges_path: outputs.flow_edges.clone(),
        abstract_locations_path: outputs.abstract_locations.clone(),
        function_summary_constraints_path: outputs.function_summary_constraints.clone(),
        function_summaries_path: outputs.function_summaries.clone(),
        fact_owners_path: outputs.fact_owners.clone(),
        call_bindings_path: outputs.call_bindings.clone(),
        diagnostics_path: outputs.diagnostics.clone(),
        translation_unit_count: manifest.translation_unit_count,
        parsed_translation_unit_count: manifest.parsed_translation_unit_count,
        failed_translation_unit_count: manifest.failed_translation_unit_count,
        function_count: manifest.function_count,
        cfg_block_count: manifest.cfg_block_count,
        cfg_edge_count: manifest.cfg_edge_count,
        cfg_element_count: manifest.cfg_element_count,
        flow_edge_count: manifest.flow_edge_count,
        def_use_edge_count: manifest.def_use_edge_count,
        def_use_jsonl_count,
        abstract_location_count: manifest.abstract_location_count,
        abstract_location_jsonl_count: abstract_locations.len(),
        function_summary_constraint_count: manifest.function_summary_constraint_count,
        function_summary_constraint_jsonl_count: function_summary_constraints.len(),
        function_summary_count: manifest.function_summary_count,
        function_summary_jsonl_count: function_summaries.len(),
        call_binding_count: manifest.call_binding_count,
        call_binding_jsonl_count: call_bindings.len(),
        diagnostic_count: manifest.diagnostic_count,
        diagnostics_jsonl_count: diagnostics_jsonl.len(),
        synthetic_cfg_count,
        flow_edge_null_cfg_binding_count,
        flow_edge_missing_tu_id_count,
        flow_edge_missing_evidence_count,
        cfg_element_missing_block_count,
    })
}

fn read_jsonl_values(path: &Path) -> Result<Vec<Value>, VerifiedFlowError> {
    let contents = fs::read_to_string(path).map_err(|source| VerifiedFlowError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    contents
        .lines()
        .enumerate()
        .filter(|(_, line)| !line.trim().is_empty())
        .map(|(index, line)| {
            serde_json::from_str(line).map_err(|source| VerifiedFlowError::Json {
                path: PathBuf::from(format!("{}:{}", path.display(), index + 1)),
                source,
            })
        })
        .collect()
}

fn succeeded_pipeline_manifest(
    request: &VerifiedFlowRequest,
    outputs: &VerifiedFlowOutputPaths,
    report: &ReverseCompileReport,
    report_paths: &ReverseCompileOutputPaths,
    flow: FlowQualitySummary,
) -> VerifiedPipelineManifest {
    VerifiedPipelineManifest {
        schema_version: VERIFIED_FLOW_SCHEMA_VERSION,
        pipeline: "verified-dump-flow-facts".to_string(),
        status: VerifiedPipelineStatus::Succeeded,
        failure_reason: None,
        project_root: request.project_root.clone(),
        compdb: request.compile_db_path.clone(),
        runner: request.runner,
        outputs: outputs.clone(),
        verify: Some(verify_manifest_section(report, report_paths)),
        flow: Some(flow),
        artifacts: artifact_manifest(outputs),
    }
}

fn failed_pipeline_manifest(
    request: &VerifiedFlowRequest,
    outputs: &VerifiedFlowOutputPaths,
    status: &str,
    reason: &str,
    verify: Option<(&ReverseCompileReport, &ReverseCompileOutputPaths)>,
    flow: Option<FlowQualitySummary>,
) -> VerifiedPipelineManifest {
    VerifiedPipelineManifest {
        schema_version: VERIFIED_FLOW_SCHEMA_VERSION,
        pipeline: "verified-dump-flow-facts".to_string(),
        status: VerifiedPipelineStatus::Failed {
            stage: status.to_string(),
        },
        failure_reason: Some(reason.to_string()),
        project_root: request.project_root.clone(),
        compdb: request.compile_db_path.clone(),
        runner: request.runner,
        outputs: outputs.clone(),
        verify: verify.map(|(report, paths)| verify_manifest_section(report, paths)),
        flow,
        artifacts: artifact_manifest(outputs),
    }
}

fn artifact_manifest(outputs: &VerifiedFlowOutputPaths) -> BTreeMap<String, VerifiedArtifact> {
    let flow_outputs = FlowOutputPaths::under(&outputs.flow_dir);
    [
        ("verify_report", outputs.verify_report.clone()),
        ("verify_markdown", outputs.verify_markdown.clone()),
        ("verified_tu_plan", outputs.verified_tu_plan.clone()),
        (
            "verified_compile_commands",
            outputs.verified_compile_commands.clone(),
        ),
        ("flow_manifest", flow_outputs.manifest),
        ("functions", flow_outputs.functions),
        ("cfg_blocks", flow_outputs.cfg_blocks),
        ("cfg_edges", flow_outputs.cfg_edges),
        ("cfg_elements", flow_outputs.cfg_elements),
        ("symbol_occurrences", flow_outputs.symbol_occurrences),
        ("var_accesses", flow_outputs.var_accesses),
        ("call_facts", flow_outputs.call_facts),
        ("flow_edges", flow_outputs.flow_edges),
        ("abstract_locations", flow_outputs.abstract_locations),
        (
            "function_summary_constraints",
            flow_outputs.function_summary_constraints,
        ),
        ("function_summaries", flow_outputs.function_summaries),
        ("fact_owners", flow_outputs.fact_owners),
        ("call_bindings", flow_outputs.call_bindings),
        ("flow_diagnostics", flow_outputs.diagnostics),
    ]
    .into_iter()
    .filter_map(|(key, path)| {
        file_fingerprint(&path).ok().map(|fingerprint| {
            (
                key.to_string(),
                VerifiedArtifact {
                    path,
                    sha256: fingerprint.sha256,
                    bytes: Some(fingerprint.bytes),
                    row_count: fingerprint.row_count,
                },
            )
        })
    })
    .collect()
}

fn verify_manifest_section(
    report: &ReverseCompileReport,
    paths: &ReverseCompileOutputPaths,
) -> VerifyManifestSection {
    VerifyManifestSection {
        status: "passed".to_string(),
        report_path: paths.json.clone(),
        report_hash: file_sha256(&paths.json).ok(),
        markdown_path: paths.markdown.clone(),
        tu_count: report.translation_unit_count,
        failed_count: report.failed_count,
        skipped_count: report.skipped_count,
        diagnostics: report.diagnostics.len(),
        assurance: VerifyAssurance {
            l0_compile_db_well_formed: report
                .assurance_levels
                .iter()
                .any(|level| level == "L0 compile_db_well_formed"),
            l1_command_sanitized: report
                .assurance_levels
                .iter()
                .any(|level| level == "L1 command_sanitized"),
            l2_syntax_semantic_valid: report
                .assurance_levels
                .iter()
                .any(|level| level == "L2 syntax_semantic_valid"),
        },
    }
}

fn file_sha256(path: &Path) -> Result<String, VerifiedFlowError> {
    file_fingerprint(path).map(|fingerprint| fingerprint.sha256)
}

fn file_fingerprint(path: &Path) -> Result<FileFingerprint, VerifiedFlowError> {
    let file = fs::File::open(path).map_err(|source| VerifiedFlowError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut reader = BufReader::new(file);
    let mut hasher = Sha256::new();
    let mut bytes = 0_u64;
    let mut row_count = 0_usize;
    let mut buffer = Vec::with_capacity(1024 * 64);
    loop {
        buffer.clear();
        let read =
            reader
                .read_until(b'\n', &mut buffer)
                .map_err(|source| VerifiedFlowError::Io {
                    path: path.to_path_buf(),
                    source,
                })?;
        if read == 0 {
            break;
        }
        bytes += read as u64;
        hasher.update(&buffer);
        if path.extension().and_then(|extension| extension.to_str()) == Some("jsonl")
            && !buffer.iter().all(|byte| byte.is_ascii_whitespace())
        {
            row_count += 1;
        }
    }
    Ok(FileFingerprint {
        sha256: format!("{:x}", hasher.finalize()),
        bytes,
        row_count: if path.extension().and_then(|extension| extension.to_str()) == Some("jsonl") {
            Some(row_count)
        } else {
            None
        },
    })
}

struct FileFingerprint {
    sha256: String,
    bytes: u64,
    row_count: Option<usize>,
}

fn write_json_pretty<T: Serialize>(path: &Path, value: &T) -> Result<(), VerifiedFlowError> {
    let json = serde_json::to_string_pretty(value).map_err(VerifiedFlowError::JsonValue)?;
    fs::write(path, json).map_err(|source| VerifiedFlowError::Io {
        path: path.to_path_buf(),
        source,
    })
}

fn write_pipeline_manifest(
    path: &Path,
    manifest: &VerifiedPipelineManifest,
) -> Result<(), VerifiedFlowError> {
    write_json_pretty(path, manifest)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VerifiedFlowOutput {
    pub manifest: VerifiedPipelineManifest,
    pub outputs: VerifiedFlowOutputPaths,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VerifiedFlowOutputPaths {
    pub pipeline_manifest: PathBuf,
    pub verify_dir: PathBuf,
    pub flow_dir: PathBuf,
    pub verify_report: PathBuf,
    pub verify_markdown: PathBuf,
    pub verified_tu_plan: PathBuf,
    pub verified_compile_commands: PathBuf,
    pub flow_manifest: PathBuf,
}

impl VerifiedFlowOutputPaths {
    pub fn under(out_dir: &Path) -> Self {
        let verify_dir = out_dir.join("verify");
        let flow_dir = out_dir.join("flow");
        Self {
            pipeline_manifest: out_dir.join("verified_pipeline_manifest.json"),
            verify_report: verify_dir.join("compile_graph_verification.json"),
            verify_markdown: verify_dir.join("compile_graph_verification.md"),
            verified_tu_plan: verify_dir.join("verified_tu_plan.json"),
            verified_compile_commands: verify_dir.join("verified_compile_commands.json"),
            flow_manifest: flow_dir.join("flow_manifest.json"),
            verify_dir,
            flow_dir,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VerifiedTuPlan {
    pub schema_version: u32,
    pub project_root: PathBuf,
    pub raw_compile_db_path: PathBuf,
    pub runner: ReverseCompileRunner,
    pub translation_units: Vec<VerifiedTranslationUnit>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VerifiedTranslationUnit {
    pub index: usize,
    pub file: String,
    pub working_dir: String,
    pub compiler: String,
    pub compiler_kind: String,
    pub compiler_wrapper: Option<String>,
    pub trusted_compiler: bool,
    pub frontend_args: Vec<String>,
    pub verification_args: Vec<String>,
    pub flow_dump_args: Vec<String>,
    pub removed_flags: Vec<String>,
    pub response_files: Vec<String>,
    pub source_exists: Option<bool>,
    pub working_dir_exists: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VerifiedCompileCommand {
    pub directory: String,
    pub file: String,
    pub arguments: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VerifiedPipelineManifest {
    pub schema_version: u32,
    pub pipeline: String,
    pub status: VerifiedPipelineStatus,
    pub failure_reason: Option<String>,
    pub project_root: PathBuf,
    pub compdb: PathBuf,
    pub runner: ReverseCompileRunner,
    pub outputs: VerifiedFlowOutputPaths,
    pub verify: Option<VerifyManifestSection>,
    pub flow: Option<FlowQualitySummary>,
    pub artifacts: BTreeMap<String, VerifiedArtifact>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VerifiedArtifact {
    pub path: PathBuf,
    pub sha256: String,
    #[serde(default)]
    pub bytes: Option<u64>,
    #[serde(default)]
    pub row_count: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum VerifiedPipelineStatus {
    Succeeded,
    Failed { stage: String },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VerifyManifestSection {
    pub status: String,
    pub report_path: PathBuf,
    pub report_hash: Option<String>,
    pub markdown_path: PathBuf,
    pub tu_count: usize,
    pub failed_count: usize,
    pub skipped_count: usize,
    pub diagnostics: usize,
    pub assurance: VerifyAssurance,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VerifyAssurance {
    pub l0_compile_db_well_formed: bool,
    pub l1_command_sanitized: bool,
    pub l2_syntax_semantic_valid: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FlowQualitySummary {
    pub manifest_path: PathBuf,
    pub functions_path: PathBuf,
    pub cfg_blocks_path: PathBuf,
    pub cfg_edges_path: PathBuf,
    pub cfg_elements_path: PathBuf,
    pub flow_edges_path: PathBuf,
    #[serde(default)]
    pub abstract_locations_path: PathBuf,
    #[serde(default)]
    pub function_summary_constraints_path: PathBuf,
    #[serde(default)]
    pub function_summaries_path: PathBuf,
    #[serde(default)]
    pub fact_owners_path: PathBuf,
    #[serde(default)]
    pub call_bindings_path: PathBuf,
    pub diagnostics_path: PathBuf,
    pub translation_unit_count: usize,
    pub parsed_translation_unit_count: usize,
    pub failed_translation_unit_count: usize,
    pub function_count: usize,
    pub cfg_block_count: usize,
    pub cfg_edge_count: usize,
    pub cfg_element_count: usize,
    pub flow_edge_count: usize,
    #[serde(default)]
    pub def_use_edge_count: usize,
    #[serde(default)]
    pub def_use_jsonl_count: usize,
    #[serde(default)]
    pub abstract_location_count: usize,
    #[serde(default)]
    pub abstract_location_jsonl_count: usize,
    #[serde(default)]
    pub function_summary_constraint_count: usize,
    #[serde(default)]
    pub function_summary_constraint_jsonl_count: usize,
    #[serde(default)]
    pub function_summary_count: usize,
    #[serde(default)]
    pub function_summary_jsonl_count: usize,
    #[serde(default)]
    pub call_binding_count: usize,
    #[serde(default)]
    pub call_binding_jsonl_count: usize,
    pub diagnostic_count: usize,
    pub diagnostics_jsonl_count: usize,
    pub synthetic_cfg_count: usize,
    pub flow_edge_null_cfg_binding_count: usize,
    pub flow_edge_missing_tu_id_count: usize,
    pub flow_edge_missing_evidence_count: usize,
    pub cfg_element_missing_block_count: usize,
}

#[derive(Debug)]
pub enum VerifiedFlowError {
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    Json {
        path: PathBuf,
        source: serde_json::Error,
    },
    JsonValue(serde_json::Error),
    ReverseCompile(ReverseCompileError),
    FlowFacts(FlowFactError),
    Gate(VerifiedFlowGateError),
}

impl VerifiedFlowError {
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::ReverseCompile(_) => VerifiedFlowExitCode::VerifyCommandFailed.code(),
            Self::Json { .. } => VerifiedFlowExitCode::VerifyReportMalformed.code(),
            Self::FlowFacts(_) => VerifiedFlowExitCode::FlowDumpFailed.code(),
            Self::Gate(error) => error.code.code(),
            Self::Io { .. } | Self::JsonValue(_) => 1,
        }
    }
}

impl fmt::Display for VerifiedFlowError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, source } => {
                write!(
                    f,
                    "verified flow I/O error at {}: {}",
                    path.display(),
                    source
                )
            }
            Self::Json { path, source } => {
                write!(
                    f,
                    "verified flow JSON error at {}: {}",
                    path.display(),
                    source
                )
            }
            Self::JsonValue(source) => write!(f, "verified flow JSON error: {source}"),
            Self::ReverseCompile(source) => write!(f, "{source}"),
            Self::FlowFacts(source) => write!(f, "{source}"),
            Self::Gate(source) => write!(f, "{source}"),
        }
    }
}

impl Error for VerifiedFlowError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Json { source, .. } => Some(source),
            Self::JsonValue(source) => Some(source),
            Self::ReverseCompile(source) => Some(source),
            Self::FlowFacts(source) => Some(source),
            Self::Gate(source) => Some(source),
        }
    }
}

impl From<ReverseCompileError> for VerifiedFlowError {
    fn from(source: ReverseCompileError) -> Self {
        Self::ReverseCompile(source)
    }
}

impl From<FlowFactError> for VerifiedFlowError {
    fn from(source: FlowFactError) -> Self {
        Self::FlowFacts(source)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedFlowGateError {
    pub code: VerifiedFlowExitCode,
    pub message: String,
}

impl VerifiedFlowGateError {
    fn new(code: VerifiedFlowExitCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl fmt::Display for VerifiedFlowGateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "verified-dump-flow-facts stopped before extraction: {}",
            self.message
        )
    }
}

impl Error for VerifiedFlowGateError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifiedFlowExitCode {
    VerifyCommandFailed,
    VerifyReportMalformed,
    AssuranceGateFailed,
    VerifyFailedCount,
    VerifySkippedCount,
    VerifyDiagnostics,
    UntrustedCompiler,
    FlowDumpFailed,
    FlowManifestMalformed,
    SyntheticCfgFound,
    FlowEdgeNullCfgBinding,
    FlowDiagnostics,
    FlowQualityGateFailed,
}

impl VerifiedFlowExitCode {
    fn code(self) -> i32 {
        match self {
            Self::VerifyCommandFailed => 10,
            Self::VerifyReportMalformed => 11,
            Self::AssuranceGateFailed => 12,
            Self::VerifyFailedCount => 13,
            Self::VerifySkippedCount => 14,
            Self::VerifyDiagnostics => 15,
            Self::UntrustedCompiler => 16,
            Self::FlowDumpFailed => 20,
            Self::FlowManifestMalformed => 21,
            Self::SyntheticCfgFound => 22,
            Self::FlowEdgeNullCfgBinding => 23,
            Self::FlowDiagnostics => 24,
            Self::FlowQualityGateFailed => 25,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verification_gate_requires_all_assurance_levels() {
        let mut report = successful_report();
        report.assurance_levels.pop();

        let error = check_verification_gate(&report).unwrap_err();

        assert_eq!(error.code, VerifiedFlowExitCode::AssuranceGateFailed);
    }

    #[test]
    fn verification_gate_requires_source_and_working_dir_existence() {
        let mut report = successful_report();
        report.runs[0].source_exists = None;

        let error = check_verification_gate(&report).unwrap_err();

        assert_eq!(error.code, VerifiedFlowExitCode::AssuranceGateFailed);
        assert!(error.message.contains("source_exists"));
    }

    #[test]
    fn verified_compile_commands_use_sanitized_frontend_args() {
        let report = successful_report();
        let plan = build_verified_tu_plan(&report);
        let commands = verified_compile_commands(&plan);

        assert_eq!(commands.len(), 1);
        assert_eq!(commands[0].arguments[0], "clang++");
        assert!(commands[0].arguments.iter().any(|arg| arg == "-Iinclude"));
        assert!(!commands[0]
            .arguments
            .iter()
            .any(|arg| arg == "-fsyntax-only"));
        assert!(!commands[0].arguments.iter().any(|arg| arg == "-c"));
        assert!(!commands[0].arguments.iter().any(|arg| arg == "-o"));
    }

    #[test]
    fn artifact_manifest_records_bytes_and_jsonl_rows() {
        let root = tempfile_dir("compiler-graph-lab-verified-artifacts");
        let outputs = VerifiedFlowOutputPaths::under(&root);
        fs::create_dir_all(&outputs.verify_dir).unwrap();
        fs::create_dir_all(&outputs.flow_dir).unwrap();
        for path in [
            outputs.verify_report.as_path(),
            outputs.verify_markdown.as_path(),
            outputs.verified_tu_plan.as_path(),
            outputs.verified_compile_commands.as_path(),
            outputs.flow_manifest.as_path(),
        ] {
            fs::write(path, "{}\n").unwrap();
        }
        let flow_outputs = FlowOutputPaths::under(&outputs.flow_dir);
        for path in [
            flow_outputs.functions,
            flow_outputs.cfg_blocks,
            flow_outputs.cfg_edges,
            flow_outputs.cfg_elements,
            flow_outputs.symbol_occurrences,
            flow_outputs.var_accesses,
            flow_outputs.call_facts,
            flow_outputs.flow_edges,
            flow_outputs.diagnostics,
        ] {
            fs::write(path, "{\"row\":1}\n{\"row\":2}\n").unwrap();
        }

        let artifacts = artifact_manifest(&outputs);

        assert_eq!(artifacts["verify_report"].bytes, Some(3));
        assert_eq!(artifacts["verify_report"].row_count, None);
        assert_eq!(artifacts["functions"].row_count, Some(2));
        assert_eq!(artifacts["functions"].bytes, Some(20));
    }

    fn successful_report() -> ReverseCompileReport {
        ReverseCompileReport {
            project_root: PathBuf::from("/repo"),
            compile_db_path: PathBuf::from("/repo/compile_commands.json"),
            runner: ReverseCompileRunner::Native,
            assurance_levels: vec![
                "L0 compile_db_well_formed".to_string(),
                "L1 command_sanitized".to_string(),
                "L2 syntax_semantic_valid".to_string(),
            ],
            translation_unit_count: 1,
            succeeded_count: 1,
            failed_count: 0,
            skipped_count: 0,
            runs: vec![ReverseCompileRun {
                translation_unit_index: 0,
                translation_unit: "/repo/main.cc".to_string(),
                working_dir: "/repo".to_string(),
                compiler: "clang++".to_string(),
                compiler_kind: "clang".to_string(),
                compiler_wrapper: None,
                trusted_compiler: true,
                arguments: vec![
                    "-Iinclude".to_string(),
                    "-DVALUE=1".to_string(),
                    "/repo/main.cc".to_string(),
                    "-fsyntax-only".to_string(),
                ],
                original_arg_count: 8,
                sanitized_arg_count: 4,
                removed_flags: vec!["-c".to_string(), "-o main.o".to_string()],
                added_flags: vec!["-fsyntax-only".to_string()],
                response_files: Vec::new(),
                source_exists: Some(true),
                working_dir_exists: Some(true),
                status: ReverseCompileRunStatus::Succeeded,
                skip_reason: None,
                exit_code: Some(0),
                stdout_bytes: 0,
                stderr_excerpt: None,
                duration_ms: 1,
            }],
            diagnostics: Vec::new(),
        }
    }

    fn tempfile_dir(name: &str) -> PathBuf {
        let mut dir = std::env::temp_dir();
        dir.push(format!(
            "{name}-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }
}
