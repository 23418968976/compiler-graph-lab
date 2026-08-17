use crate::program_graph::{
    ProgramGraphManifest, ProgramGraphStatus, PROGRAM_GRAPH_SCHEMA_VERSION,
};
use crate::verified_flow::{VerifiedArtifact, VerifiedPipelineManifest};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::error::Error;
use std::fmt;
use std::fs;
use std::io::{BufRead, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

pub const TRACE_GRAPH_SCHEMA_VERSION: u32 = 1;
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
const TRACE_NODE_KEYSET_RECORD_KIND: u32 = 101;
const TRACE_EDGE_KEYSET_RECORD_KIND: u32 = 102;
const TRACE_CFG_LINK_KEYSET_RECORD_KIND: u32 = 103;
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
const TRACE_NODE_KEYSET_SCHEMA: &str = "trace_node_keyset_v1:sha256_node_id:[u8;32]";
const TRACE_EDGE_KEYSET_SCHEMA: &str = "trace_edge_keyset_v1:sha256_edge_id:[u8;32]";
const TRACE_CFG_LINK_KEYSET_SCHEMA: &str =
    "trace_cfg_link_keyset_v1:sha256_cfg_element_node_id:[u8;32]";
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
const TRACE_COMPACT_BUF_CAPACITY: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceGraphRequest {
    pub program_graph_manifest: PathBuf,
    pub out_dir: PathBuf,
    pub emit_audit_jsonl: bool,
    pub emit_keysets: bool,
}

pub fn build_trace_graph(request: &TraceGraphRequest) -> Result<TraceGraphOutput, TraceGraphError> {
    let total_started = Instant::now();
    fs::create_dir_all(&request.out_dir).map_err(|source| TraceGraphError::Io {
        path: request.out_dir.clone(),
        source,
    })?;
    let outputs = TraceGraphOutputPaths::under(&request.out_dir);
    let input_program_graph_manifest_sha256 = file_sha256(&request.program_graph_manifest)?;
    let mut diagnostics = Vec::new();
    let mut phase_timings = Vec::new();

    let phase_started = Instant::now();
    let program_graph = read_json::<ProgramGraphManifest>(&request.program_graph_manifest)?;
    phase_timings.push(TraceGraphPhaseTiming::from_elapsed(
        "read_program_graph_manifest",
        phase_started,
    ));

    if program_graph.schema_version != PROGRAM_GRAPH_SCHEMA_VERSION {
        diagnostics.push(TraceGraphDiagnostic::error(
            "unsupported_program_graph_schema",
            format!(
                "expected Program Graph schema_version {}, got {}",
                PROGRAM_GRAPH_SCHEMA_VERSION, program_graph.schema_version
            ),
        ));
    }
    if program_graph.status != ProgramGraphStatus::Succeeded {
        diagnostics.push(TraceGraphDiagnostic::error(
            "program_graph_not_succeeded",
            "Trace Graph requires a succeeded Program Graph manifest",
        ));
    }
    if program_graph.blocking_defect_count > 0 {
        diagnostics.push(TraceGraphDiagnostic::error(
            "program_graph_has_blocking_defects",
            format!(
                "Program Graph manifest records {} blocking defects",
                program_graph.blocking_defect_count
            ),
        ));
    }

    let phase_started = Instant::now();
    let program_artifacts = validate_program_graph_artifacts(&program_graph, &mut diagnostics)?;
    let verified_artifacts = validate_verified_artifacts(&program_graph, &mut diagnostics)?;
    phase_timings.push(TraceGraphPhaseTiming::from_elapsed(
        "validate_trace_inputs",
        phase_started,
    ));

    if !diagnostics.is_empty() {
        return write_trace_failure(
            request,
            &outputs,
            input_program_graph_manifest_sha256,
            phase_timings,
            diagnostics,
        );
    }

    let phase_started = Instant::now();
    let facts = TraceFactTables::read(&program_artifacts)?;
    phase_timings.push(TraceGraphPhaseTiming::from_elapsed(
        "load_trace_indexes",
        phase_started,
    ));

    let phase_started = Instant::now();
    let build = write_trace_graph_files(
        &outputs,
        &verified_artifacts,
        &facts,
        request.emit_audit_jsonl,
        request.emit_keysets,
        &mut diagnostics,
    )?;
    phase_timings.push(TraceGraphPhaseTiming::from_elapsed(
        "write_trace_graph_artifacts",
        phase_started,
    ));

    let phase_started = Instant::now();
    let (integrity, integrity_stats) = write_trace_integrity(&outputs, &build, &mut diagnostics)?;
    let integrity_ms = phase_started.elapsed().as_millis() as u64;
    phase_timings.push(TraceGraphPhaseTiming::from_elapsed(
        "write_trace_integrity",
        phase_started,
    ));

    let status = if integrity.blocking_defect_count == 0 && diagnostics.is_empty() {
        TraceGraphStatus::Succeeded
    } else {
        TraceGraphStatus::Failed
    };
    let phase_started = Instant::now();
    let diagnostics_stats = write_diagnostics(&outputs.diagnostics, &diagnostics)?;
    phase_timings.push(TraceGraphPhaseTiming::from_elapsed(
        "write_diagnostics",
        phase_started,
    ));
    let mut output_artifacts = build.artifacts.clone();
    insert_artifact("trace_integrity", integrity_stats, &mut output_artifacts);
    insert_artifact("diagnostics", diagnostics_stats, &mut output_artifacts);
    let output_stats = output_stats_from_artifacts(&output_artifacts);
    let compact_artifact_bytes = compact_stat_subset(&output_stats.bytes);
    let compact_artifact_sha256 = compact_stat_subset(&output_stats.sha256);
    let compact_row_counts = compact_stat_subset(&output_stats.rows);
    let mut compact_phase_timings = build.compact_phase_timings.clone();
    compact_phase_timings.insert("integrity_ms".to_string(), integrity_ms);
    compact_phase_timings.insert(
        "total_ms".to_string(),
        total_started.elapsed().as_millis() as u64,
    );
    let manifest = TraceGraphManifest {
        schema_version: TRACE_GRAPH_SCHEMA_VERSION,
        graph_type: "compiler_verified_trace_graph".to_string(),
        output_mode: "compact".to_string(),
        status,
        failure_reason: diagnostics
            .first()
            .map(|diagnostic| diagnostic.message.clone()),
        input_program_graph_manifest: request.program_graph_manifest.clone(),
        input_program_graph_manifest_sha256,
        outputs: outputs.clone(),
        trace_compact_manifest: Some(outputs.compact.manifest.clone()),
        full_trace_jsonl_emitted: false,
        trace_keysets_emitted: request.emit_keysets,
        node_count: integrity.node_count,
        edge_count: integrity.edge_count,
        function_count: build.function_count,
        cfg_block_count: build.cfg_block_count,
        cfg_element_count: build.cfg_element_count,
        occurrence_count: build.occurrence_count,
        callsite_count: integrity.callsite_count,
        callee_boundary_count: integrity.callee_boundary_count,
        callee_boundary_by_reason: integrity.callee_boundary_by_reason.clone(),
        blocking_defect_count: integrity.blocking_defect_count,
        unanchored_component_count: integrity.unanchored_component_count,
        diagnostics_count: diagnostics.len(),
        integrity,
        used_artifacts: used_artifact_info(&program_artifacts, &verified_artifacts)?,
        phase_timings,
        artifact_bytes: output_stats.bytes,
        artifact_sha256: output_stats.sha256,
        row_counts: output_stats.rows,
        compact_artifact_bytes,
        compact_artifact_sha256,
        compact_row_counts,
        compact_phase_timings,
    };
    write_json_pretty(&outputs.manifest, &manifest)?;

    if manifest.status == TraceGraphStatus::Failed {
        return Err(TraceGraphError::Gate { diagnostics });
    }

    Ok(TraceGraphOutput { manifest, outputs })
}

fn validate_program_graph_artifacts(
    manifest: &ProgramGraphManifest,
    diagnostics: &mut Vec<TraceGraphDiagnostic>,
) -> Result<ProgramGraphTraceArtifacts, TraceGraphError> {
    let artifacts = ProgramGraphTraceArtifacts {
        function_index: manifest.outputs.function_index.clone(),
        cfg_index: manifest.outputs.cfg_index.clone(),
        occurrence_id_table: manifest.outputs.occurrence_compact.id_table.clone(),
        occurrence_trace_rows: manifest.outputs.occurrence_compact.trace_rows.clone(),
    };
    for (key, path) in [
        ("function_index", artifacts.function_index.as_path()),
        ("cfg_index", artifacts.cfg_index.as_path()),
        (
            "occurrence_id_table",
            artifacts.occurrence_id_table.as_path(),
        ),
        (
            "occurrence_trace_rows",
            artifacts.occurrence_trace_rows.as_path(),
        ),
    ] {
        validate_known_hash(key, path, &manifest.artifact_sha256, diagnostics)?;
    }
    Ok(artifacts)
}

fn validate_verified_artifacts(
    manifest: &ProgramGraphManifest,
    diagnostics: &mut Vec<TraceGraphDiagnostic>,
) -> Result<VerifiedTraceArtifacts, TraceGraphError> {
    if file_sha256(&manifest.input_verified_pipeline_manifest)?
        != manifest.input_verified_pipeline_manifest_sha256
    {
        diagnostics.push(TraceGraphDiagnostic::error(
            "program_graph_input_manifest_hash_mismatch",
            "Program Graph input verified pipeline manifest hash does not match",
        ));
    }
    let verified =
        read_json::<VerifiedPipelineManifest>(&manifest.input_verified_pipeline_manifest)?;
    let input_base = manifest
        .input_verified_pipeline_manifest
        .parent()
        .unwrap_or_else(|| Path::new("."));
    let artifacts = VerifiedTraceArtifacts {
        cfg_edges: required_verified_artifact(&verified, input_base, "cfg_edges", diagnostics),
        cfg_elements: required_verified_artifact(
            &verified,
            input_base,
            "cfg_elements",
            diagnostics,
        ),
        call_facts: required_verified_artifact(&verified, input_base, "call_facts", diagnostics),
        flow_edges: required_verified_artifact(&verified, input_base, "flow_edges", diagnostics),
    };
    Ok(artifacts)
}

fn validate_known_hash(
    key: &str,
    path: &Path,
    hashes: &BTreeMap<String, String>,
    diagnostics: &mut Vec<TraceGraphDiagnostic>,
) -> Result<(), TraceGraphError> {
    let Some(expected) = hashes.get(key) else {
        diagnostics.push(TraceGraphDiagnostic::error(
            "missing_program_graph_artifact_hash",
            format!("Program Graph manifest does not record hash for `{key}`"),
        ));
        return Ok(());
    };
    if !path.exists() {
        diagnostics.push(TraceGraphDiagnostic::error(
            "missing_program_graph_artifact",
            format!(
                "Program Graph artifact `{key}` is missing at {}",
                path.display()
            ),
        ));
        return Ok(());
    }
    let actual = file_sha256(path)?;
    if actual != *expected {
        diagnostics.push(TraceGraphDiagnostic::error(
            "program_graph_artifact_hash_mismatch",
            format!("Program Graph artifact `{key}` hash does not match manifest"),
        ));
    }
    Ok(())
}

fn required_verified_artifact(
    manifest: &VerifiedPipelineManifest,
    input_base: &Path,
    key: &str,
    diagnostics: &mut Vec<TraceGraphDiagnostic>,
) -> ArtifactPath {
    let Some(artifact) = manifest.artifacts.get(key) else {
        diagnostics.push(TraceGraphDiagnostic::error(
            "missing_verified_artifact",
            format!("verified pipeline manifest does not provide `{key}`"),
        ));
        return ArtifactPath {
            path: PathBuf::new(),
            sha256: String::new(),
        };
    };
    let path = resolve_verified_path(input_base, artifact);
    if !path.exists() {
        diagnostics.push(TraceGraphDiagnostic::error(
            "missing_verified_artifact",
            format!("verified artifact `{key}` is missing at {}", path.display()),
        ));
        return ArtifactPath {
            path,
            sha256: artifact.sha256.clone(),
        };
    }
    match file_sha256(&path) {
        Ok(actual) if actual == artifact.sha256 => {}
        Ok(_) => diagnostics.push(TraceGraphDiagnostic::error(
            "verified_artifact_hash_mismatch",
            format!("verified artifact `{key}` hash does not match manifest"),
        )),
        Err(error) => diagnostics.push(TraceGraphDiagnostic::error(
            "verified_artifact_unreadable",
            format!("verified artifact `{key}` cannot be read: {error}"),
        )),
    }
    ArtifactPath {
        path,
        sha256: artifact.sha256.clone(),
    }
}

fn resolve_verified_path(input_base: &Path, artifact: &VerifiedArtifact) -> PathBuf {
    if artifact.path.is_absolute() {
        artifact.path.clone()
    } else {
        input_base.join(&artifact.path)
    }
}

fn write_trace_graph_files(
    outputs: &TraceGraphOutputPaths,
    verified_artifacts: &VerifiedTraceArtifacts,
    facts: &TraceFactTables,
    emit_audit_jsonl: bool,
    emit_keysets: bool,
    diagnostics: &mut Vec<TraceGraphDiagnostic>,
) -> Result<TraceBuildSummary, TraceGraphError> {
    let mut writer = TraceCompactWriter::create(&outputs.compact, emit_audit_jsonl, emit_keysets)?;

    for function_id in facts.functions.keys() {
        writer.emit_node(function_node_id(function_id), "function", None);
    }

    for (block_id, block) in &facts.cfg_blocks {
        writer.emit_node(cfg_block_node_id(block_id), "cfg_block", None);
        if let Some(function_id) = block.function_id.as_deref() {
            if let Some(edge) = writer.emit_edge(
                format!("trace:function_contains_cfg_block:{function_id}:{block_id}"),
                "function_contains_cfg_block",
                &function_node_id(function_id),
                &cfg_block_node_id(block_id),
                None,
            ) {
                writer.push_cfg_link_audit(json!({
                    "edge_ordinal": edge.edge_ordinal,
                    "kind": "function_contains_cfg_block",
                }));
            }
        }
    }

    let mut cfg_element_count = 0;
    for_each_jsonl_typed(
        &verified_artifacts.cfg_elements.path,
        |element: CfgElementRow| {
            let Some(element_id) = element.element_id.as_deref() else {
                diagnostics.push(TraceGraphDiagnostic::error(
                    "missing_cfg_element_id",
                    "cfg element is missing element_id",
                ));
                return Ok(());
            };
            cfg_element_count += 1;
            let cfg_element_ordinal =
                writer.emit_node(cfg_element_node_id(element_id), "cfg_element", None);
            let block_id = element.block_id.as_deref();
            if let Some(block_id) = block_id {
                if let Some(edge) = writer.emit_edge(
                    format!("trace:cfg_block_contains_cfg_element:{block_id}:{element_id}"),
                    "cfg_block_contains_cfg_element",
                    &cfg_block_node_id(block_id),
                    &cfg_element_node_id(element_id),
                    None,
                ) {
                    writer.push_cfg_link_audit(json!({
                        "edge_ordinal": edge.edge_ordinal,
                        "kind": "cfg_block_contains_cfg_element",
                    }));
                }
            }
            let function_id = element.function_id.as_deref().or_else(|| {
                block_id.and_then(|block_id| {
                    facts
                        .cfg_blocks
                        .get(block_id)
                        .and_then(|block| block.function_id.as_deref())
                })
            });
            let cfg_block_ordinal = block_id
                .and_then(|block_id| writer.node_ordinal(&cfg_block_node_id(block_id)))
                .map(|ordinal| ordinal as u64)
                .unwrap_or(TRACE_UNKNOWN_ORDINAL);
            let function_ordinal = function_id
                .and_then(|function_id| writer.node_ordinal(&function_node_id(function_id)))
                .map(|ordinal| ordinal as u64)
                .unwrap_or(TRACE_UNKNOWN_ORDINAL);
            let (line, column) = source_start_line_column(element.range.as_ref());
            let source_file_ordinal = element
                .path
                .as_deref()
                .or(element.relative_path.as_deref())
                .map(stable_u64_from_str)
                .unwrap_or(TRACE_UNKNOWN_ORDINAL);
            let mut flags = TRACE_FLAG_HAS_CFG_ELEMENT;
            if cfg_block_ordinal != TRACE_UNKNOWN_ORDINAL {
                flags |= TRACE_FLAG_HAS_CFG_BLOCK;
            }
            if function_ordinal != TRACE_UNKNOWN_ORDINAL {
                flags |= TRACE_FLAG_HAS_FUNCTION;
            }
            let tu_id = element.tu_id.unwrap_or(TRACE_UNKNOWN_ORDINAL);
            if tu_id != TRACE_UNKNOWN_ORDINAL {
                flags |= TRACE_FLAG_HAS_TU;
            }
            if line.is_some() && column.is_some() && source_file_ordinal != TRACE_UNKNOWN_ORDINAL {
                flags |= TRACE_FLAG_HAS_SOURCE_SPAN;
            }
            writer.push_cfg_link_record(
                &cfg_element_node_id(element_id),
                CfgLinkRecord {
                    cfg_element_ordinal: cfg_element_ordinal as u64,
                    cfg_block_ordinal,
                    function_ordinal,
                    tu_id_or_unknown: tu_id,
                    source_file_hash_ordinal: source_file_ordinal,
                    line: line.unwrap_or(0),
                    column: column.unwrap_or(0),
                    flags,
                },
            );
            Ok(())
        },
    )?;

    let mut occurrence_count = 0;
    for_each_jsonl_typed(
        &facts.occurrence_trace_rows,
        |occurrence: OccurrenceTraceRow| {
            occurrence_count += 1;
            let node_id = occurrence_node_id(occurrence.ordinal);
            let node_ordinal =
                writer.emit_node(node_id, "occurrence", Some(occurrence.ordinal.to_string()));
            writer.push_occurrence_trace(json!({
                "occurrence_ordinal": occurrence.ordinal,
                "node_ordinal": node_ordinal,
            }));
            if let Some(element_id) = occurrence.cfg_element_id.as_deref() {
                writer.emit_edge(
                    format!(
                        "trace:cfg_element_contains_occurrence:{element_id}:{}",
                        occurrence.ordinal
                    ),
                    "cfg_element_contains_occurrence",
                    &cfg_element_node_id(element_id),
                    &occurrence_node_id(occurrence.ordinal),
                    None,
                );
            }
            Ok(())
        },
    )?;

    for_each_jsonl_typed(
        &verified_artifacts.cfg_edges.path,
        |cfg_edge: CfgEdgeRow| {
            let Some(edge_id) = cfg_edge.edge_id.as_deref() else {
                diagnostics.push(TraceGraphDiagnostic::error(
                    "missing_cfg_edge_id",
                    "cfg edge is missing edge_id",
                ));
                return Ok(());
            };
            let Some(from_block_id) = cfg_edge.from_block_id.as_deref() else {
                return Ok(());
            };
            let Some(to_block_id) = cfg_edge.to_block_id.as_deref() else {
                return Ok(());
            };
            if let Some(edge) = writer.emit_edge(
                format!("trace:cfg_successor:{edge_id}"),
                "cfg_successor",
                &cfg_block_node_id(from_block_id),
                &cfg_block_node_id(to_block_id),
                None,
            ) {
                writer.push_cfg_link_audit(json!({
                    "edge_ordinal": edge.edge_ordinal,
                    "kind": "cfg_successor",
                }));
            }
            Ok(())
        },
    )?;

    for_each_jsonl_typed(
        &verified_artifacts.flow_edges.path,
        |flow_edge: FlowEdgeRow| {
            let Some(edge_id) = flow_edge.edge_id.as_deref() else {
                return Ok(());
            };
            let Some(from) = flow_edge
                .from_occurrence_id
                .as_deref()
                .and_then(|id| facts.occurrence_ordinals.get(id))
                .copied()
            else {
                diagnostics.push(TraceGraphDiagnostic::error(
                    "missing_flow_occurrence_ordinal",
                    "flow edge from_occurrence_id is not present in occurrence compact table",
                ));
                return Ok(());
            };
            let Some(to) = flow_edge
                .to_occurrence_id
                .as_deref()
                .and_then(|id| facts.occurrence_ordinals.get(id))
                .copied()
            else {
                diagnostics.push(TraceGraphDiagnostic::error(
                    "missing_flow_occurrence_ordinal",
                    "flow edge to_occurrence_id is not present in occurrence compact table",
                ));
                return Ok(());
            };
            let trace_kind = if flow_edge.kind.as_deref() == Some("def_use") {
                "def_use"
            } else {
                "flow"
            };
            writer.emit_edge(
                format!("trace:{trace_kind}:{edge_id}"),
                trace_kind,
                &occurrence_node_id(from),
                &occurrence_node_id(to),
                Some(edge_id.to_string()),
            );
            Ok(())
        },
    )?;

    let mut callsite_count = 0;
    let mut boundary_nodes = BTreeMap::<String, BoundaryNode>::new();
    let mut callee_boundary_by_reason = BTreeMap::<String, usize>::new();
    for_each_jsonl_typed(&verified_artifacts.call_facts.path, |call: CallFactRow| {
        let Some(call_id) = call.call_id.as_deref() else {
            diagnostics.push(TraceGraphDiagnostic::error(
                "missing_callsite_id",
                "call fact is missing call_id",
            ));
            return Ok(());
        };
        callsite_count += 1;
        let callsite_node = callsite_node_id(call_id);
        let callsite_ordinal = writer.emit_node(callsite_node.clone(), "callsite", None);
        if let Some(element_id) = call.cfg_element_id.as_deref() {
            writer.emit_edge(
                format!("trace:callsite_at_cfg_element:{element_id}:{call_id}"),
                "callsite_at_cfg_element",
                &cfg_element_node_id(element_id),
                &callsite_node_id(call_id),
                None,
            );
        }
        let arg_start = writer.call_argument_count();
        let mut argument_occurrence_ordinals = Vec::new();
        let mut argument_node_ordinals = Vec::new();
        for (index, occurrence_id) in call.argument_occurrence_ids.iter().enumerate() {
            let Some(ordinal) = facts.occurrence_ordinals.get(occurrence_id).copied() else {
                diagnostics.push(TraceGraphDiagnostic::error(
                    "missing_call_argument_ordinal",
                    "call argument occurrence id is not present in occurrence compact table",
                ));
                continue;
            };
            argument_occurrence_ordinals.push(ordinal);
            if let Some(edge) = writer.emit_edge(
                format!("trace:call_argument:{call_id}:{index}:{ordinal}"),
                "call_argument",
                &callsite_node_id(call_id),
                &occurrence_node_id(ordinal),
                None,
            ) {
                argument_node_ordinals.push(edge.to_ordinal);
            }
            writer.push_call_argument_record(CallArgumentRecord {
                callsite_ordinal: callsite_ordinal as u64,
                arg_index: index as u32,
                occurrence_ordinal: ordinal as u64,
                flags: 0,
            });
        }
        let arg_count = writer.call_argument_count() - arg_start;
        let resolution_start = writer.call_resolution_count();
        let callee_resolution;
        let mut callee_resolution_reason = None::<String>;
        let mut callee_node_ordinal = None::<usize>;
        if let Some(function_id) = call
            .callee_usr
            .as_deref()
            .and_then(|usr| facts.function_by_usr.get(usr))
        {
            callee_resolution = "direct";
            if let Some(edge) = writer.emit_edge(
                format!("trace:call_resolves_to_function:{call_id}:{function_id}"),
                "call_resolves_to_function",
                &callsite_node_id(call_id),
                &function_node_id(function_id),
                None,
            ) {
                callee_node_ordinal = Some(edge.to_ordinal);
            }
            if let Some(target_ordinal) = callee_node_ordinal {
                writer.push_call_resolution_record(CallResolutionRecord {
                    callsite_ordinal: callsite_ordinal as u64,
                    target_kind: TRACE_CALL_TARGET_FUNCTION,
                    target_ordinal: target_ordinal as u64,
                    reason: TRACE_CALL_REASON_DIRECT,
                    flags: 0,
                });
            }
        } else {
            let reason =
                callee_boundary_reason(call.callee_usr.as_deref(), call.callee_name.as_deref());
            *callee_boundary_by_reason
                .entry(reason.to_string())
                .or_insert(0) += 1;
            let key = boundary_key(
                reason,
                call.callee_usr.as_deref(),
                call.callee_name.as_deref(),
                call_id,
            );
            let next_index = boundary_nodes.len();
            if !boundary_nodes.contains_key(&key) {
                let boundary = BoundaryNode {
                    node_id: boundary_node_id(&key, next_index),
                    reason: reason.to_string(),
                    callee_usr: call.callee_usr.clone(),
                    callee_name: call.callee_name.clone(),
                };
                let boundary_ordinal =
                    writer.emit_node(boundary.node_id.clone(), "callee_boundary", None);
                writer.push_boundary(json!({
                    "node_ordinal": boundary_ordinal,
                    "node_id": boundary.node_id,
                    "reason": boundary.reason,
                    "callee_usr": boundary.callee_usr,
                    "callee_name": boundary.callee_name,
                }));
                boundary_nodes.insert(key.clone(), boundary);
            }
            let boundary = boundary_nodes
                .get(&key)
                .expect("boundary was just inserted");
            callee_resolution = "boundary";
            callee_resolution_reason = Some(reason.to_string());
            if let Some(edge) = writer.emit_edge(
                format!(
                    "trace:call_resolves_to_boundary:{call_id}:{}",
                    boundary.node_id
                ),
                "call_resolves_to_boundary",
                &callsite_node_id(call_id),
                &boundary.node_id,
                None,
            ) {
                callee_node_ordinal = Some(edge.to_ordinal);
            }
            if let Some(target_ordinal) = callee_node_ordinal {
                writer.push_call_resolution_record(CallResolutionRecord {
                    callsite_ordinal: callsite_ordinal as u64,
                    target_kind: TRACE_CALL_TARGET_BOUNDARY,
                    target_ordinal: target_ordinal as u64,
                    reason: call_resolution_reason_code(reason),
                    flags: 0,
                });
            }
        }
        let resolution_count = writer.call_resolution_count() - resolution_start;
        let cfg_element_ordinal = call
            .cfg_element_id
            .as_deref()
            .and_then(|element_id| writer.node_ordinal(&cfg_element_node_id(element_id)))
            .map(|ordinal| ordinal as u64)
            .unwrap_or(TRACE_UNKNOWN_ORDINAL);
        let function_ordinal = call
            .enclosing_function_id
            .as_deref()
            .and_then(|function_id| writer.node_ordinal(&function_node_id(function_id)))
            .map(|ordinal| ordinal as u64)
            .unwrap_or(TRACE_UNKNOWN_ORDINAL);
        let mut flags = 0_u32;
        if cfg_element_ordinal != TRACE_UNKNOWN_ORDINAL {
            flags |= TRACE_FLAG_HAS_CFG_ELEMENT;
        }
        if function_ordinal != TRACE_UNKNOWN_ORDINAL {
            flags |= TRACE_FLAG_HAS_FUNCTION;
        }
        let tu_id = call.tu_id.unwrap_or(TRACE_UNKNOWN_ORDINAL);
        if tu_id != TRACE_UNKNOWN_ORDINAL {
            flags |= TRACE_FLAG_HAS_TU;
        }
        writer.push_callsite_record(CallsiteRecord {
            callsite_ordinal: callsite_ordinal as u64,
            cfg_element_ordinal,
            function_ordinal,
            tu_id_or_unknown: tu_id,
            arg_start: arg_start as u64,
            arg_count: arg_count as u32,
            resolution_start: resolution_start as u64,
            resolution_count: resolution_count as u32,
            flags,
        });
        writer.push_callsite_trace_audit(json!({
            "callsite_id": call_id,
            "node_ordinal": callsite_ordinal,
            "tu_id": call.tu_id,
            "caller_function_id": call.enclosing_function_id,
            "cfg_block_id": call.cfg_block_id,
            "cfg_element_id": call.cfg_element_id,
            "callee_usr": call.callee_usr,
            "callee_name": call.callee_name,
            "callee_resolution": callee_resolution,
            "callee_resolution_reason": callee_resolution_reason,
            "callee_node_ordinal": callee_node_ordinal,
            "argument_occurrence_ordinals": argument_occurrence_ordinals,
            "argument_node_ordinals": argument_node_ordinals,
            "path": call.path,
            "relative_path": call.relative_path,
            "range": call.range,
            "confidence": call.confidence,
        }));
        Ok(())
    })?;

    let callee_boundary_count = boundary_nodes.len();
    let finish = writer.finish(TraceCompactManifestInput {
        function_count: facts.function_count,
        cfg_block_count: facts.cfg_block_count,
        cfg_element_count,
        occurrence_count,
        callsite_count,
        callee_boundary_count,
    })?;
    Ok(TraceBuildSummary {
        node_count: finish.node_count,
        edge_count: finish.edge_count,
        function_count: facts.function_count,
        cfg_block_count: facts.cfg_block_count,
        cfg_element_count,
        occurrence_count,
        callsite_count,
        callee_boundary_count,
        callee_boundary_by_reason,
        component_summary: finish.component_summary,
        compact_phase_timings: finish.phase_timings,
        artifacts: finish.artifacts,
    })
}

fn write_trace_integrity(
    outputs: &TraceGraphOutputPaths,
    build: &TraceBuildSummary,
    diagnostics: &mut Vec<TraceGraphDiagnostic>,
) -> Result<(TraceGraphIntegritySummary, TraceGraphArtifactInfo), TraceGraphError> {
    let component = build.component_summary.clone();
    let graph_edge_missing_endpoint_count = component.graph_edge_missing_endpoint_count;
    if graph_edge_missing_endpoint_count > 0 {
        diagnostics.push(TraceGraphDiagnostic::error(
            "trace_graph_edge_missing_endpoint",
            format!(
                "trace graph has {} edges with missing endpoints",
                graph_edge_missing_endpoint_count
            ),
        ));
    }
    if component.unanchored_component_count > 0 {
        diagnostics.push(TraceGraphDiagnostic::error(
            "trace_graph_unanchored_component",
            format!(
                "trace graph has {} unanchored components",
                component.unanchored_component_count
            ),
        ));
    }
    let blocking_defect_count =
        graph_edge_missing_endpoint_count + component.unanchored_component_count;
    let summary = TraceGraphIntegritySummary {
        node_count: build.node_count,
        edge_count: build.edge_count,
        callsite_count: build.callsite_count,
        callee_boundary_count: build.callee_boundary_count,
        callee_boundary_by_reason: build.callee_boundary_by_reason.clone(),
        disconnected_component_count: component.disconnected_component_count,
        unanchored_component_count: component.unanchored_component_count,
        graph_edge_missing_endpoint_count,
        blocking_defect_count,
    };
    let report = TraceGraphIntegrityReport {
        schema_version: TRACE_GRAPH_SCHEMA_VERSION,
        report_type: "trace_graph_integrity".to_string(),
        status: if blocking_defect_count == 0 {
            TraceGraphStatus::Succeeded
        } else {
            TraceGraphStatus::Failed
        },
        summary: summary.clone(),
    };
    let stats = write_json_pretty_with_stats(&outputs.integrity, &report)?;
    Ok((summary, stats))
}

#[allow(dead_code)]
fn trace_component_summary(
    outputs: &TraceGraphOutputPaths,
) -> Result<TraceComponentSummary, TraceGraphError> {
    let node_rows = read_trace_node_table(&outputs.compact.node_table_bin)?;
    let edge_rows = read_trace_edge_table(&outputs.compact.edge_table_bin)?;
    let mut node_kinds = BTreeMap::<usize, u8>::new();
    let mut anchors = BTreeSet::<usize>::new();
    for node in node_rows {
        if matches!(
            trace_node_kind_from_code(node.kind),
            Some("function" | "cfg_block" | "cfg_element")
        ) {
            anchors.insert(node.ordinal);
        }
        node_kinds.insert(node.ordinal, node.kind);
    }
    if node_kinds.is_empty() {
        return Ok(TraceComponentSummary::default());
    }

    let union_len = node_kinds.keys().next_back().copied().unwrap_or_default() + 1;
    let mut union_find = UnionFind::new(union_len);
    let mut graph_edge_missing_endpoint_count = 0;
    for edge in edge_rows {
        if !node_kinds.contains_key(&edge.from_ordinal)
            || !node_kinds.contains_key(&edge.to_ordinal)
        {
            graph_edge_missing_endpoint_count += 1;
            continue;
        }
        union_find.union(edge.from_ordinal, edge.to_ordinal);
    }

    let mut roots = BTreeSet::new();
    let mut anchored_roots = BTreeSet::new();
    for ordinal in node_kinds.keys().copied() {
        let root = union_find.find(ordinal);
        roots.insert(root);
        if anchors.contains(&ordinal) {
            anchored_roots.insert(root);
        }
    }

    Ok(TraceComponentSummary {
        disconnected_component_count: roots.len(),
        unanchored_component_count: roots.difference(&anchored_roots).count(),
        graph_edge_missing_endpoint_count,
    })
}

fn trace_component_summary_from_parts(
    node_count: usize,
    anchors: &BTreeSet<usize>,
    edge_pairs: &[(usize, usize)],
    graph_edge_missing_endpoint_count: usize,
) -> TraceComponentSummary {
    if node_count == 0 {
        return TraceComponentSummary {
            graph_edge_missing_endpoint_count,
            ..TraceComponentSummary::default()
        };
    }
    let mut union_find = UnionFind::new(node_count);
    for (from, to) in edge_pairs {
        if *from < node_count && *to < node_count {
            union_find.union(*from, *to);
        }
    }

    let mut roots = BTreeSet::new();
    let mut anchored_roots = BTreeSet::new();
    for ordinal in 0..node_count {
        let root = union_find.find(ordinal);
        roots.insert(root);
        if anchors.contains(&ordinal) {
            anchored_roots.insert(root);
        }
    }
    TraceComponentSummary {
        disconnected_component_count: roots.len(),
        unanchored_component_count: roots.difference(&anchored_roots).count(),
        graph_edge_missing_endpoint_count,
    }
}

#[derive(Debug, Clone, Copy)]
struct TraceBinaryNodeRow {
    ordinal: usize,
    kind: u8,
}

#[derive(Debug, Clone, Copy)]
#[allow(dead_code)]
struct TraceBinaryEdgeRow {
    from_ordinal: usize,
    to_ordinal: usize,
    kind: u8,
}

#[derive(Debug, Clone, Copy)]
#[allow(dead_code)]
struct TraceBinaryCfgLinkRow {
    cfg_element_ordinal: u64,
    cfg_block_ordinal: u64,
    function_ordinal: u64,
    tu_id_or_unknown: u64,
    source_file_hash_ordinal: u64,
    line: u32,
    column: u32,
    flags: u32,
}

#[derive(Debug, Clone, Copy)]
#[allow(dead_code)]
struct TraceBinaryCallsiteRow {
    callsite_ordinal: u64,
    cfg_element_ordinal: u64,
    function_ordinal: u64,
    tu_id_or_unknown: u64,
    arg_start: u64,
    arg_count: u32,
    resolution_start: u64,
    resolution_count: u32,
    flags: u32,
}

#[derive(Debug, Clone, Copy)]
#[allow(dead_code)]
struct TraceBinaryCallArgumentRow {
    callsite_ordinal: u64,
    arg_index: u32,
    occurrence_ordinal: u64,
    flags: u32,
}

#[derive(Debug, Clone, Copy)]
#[allow(dead_code)]
struct TraceBinaryCallResolutionRow {
    callsite_ordinal: u64,
    target_kind: u32,
    target_ordinal: u64,
    reason: u32,
    flags: u32,
}

fn read_trace_node_table(path: &Path) -> Result<Vec<TraceBinaryNodeRow>, TraceGraphError> {
    let bytes = fs::read(path).map_err(|source| TraceGraphError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let header = read_binary_header(
        path,
        &bytes,
        TRACE_NODE_RECORD_KIND,
        trace_binary_schema_hash(TRACE_NODE_TABLE_SCHEMA),
    )?;
    let mut offset = TRACE_BINARY_HEADER_LEN;
    let mut rows = Vec::with_capacity(header.record_count);
    for _ in 0..header.record_count {
        let ordinal = read_u64_from_bytes(path, &bytes, &mut offset)? as usize;
        let kind = read_u8_from_bytes(path, &bytes, &mut offset)?;
        skip_str_in_bytes(path, &bytes, &mut offset)?;
        skip_optional_str_in_bytes(path, &bytes, &mut offset)?;
        rows.push(TraceBinaryNodeRow { ordinal, kind });
    }
    ensure_no_trailing_bytes(path, bytes.len(), offset)?;
    Ok(rows)
}

fn read_trace_edge_table(path: &Path) -> Result<Vec<TraceBinaryEdgeRow>, TraceGraphError> {
    let bytes = fs::read(path).map_err(|source| TraceGraphError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let header = read_binary_header(
        path,
        &bytes,
        TRACE_EDGE_RECORD_KIND,
        trace_binary_schema_hash(TRACE_EDGE_TABLE_SCHEMA),
    )?;
    let mut offset = TRACE_BINARY_HEADER_LEN;
    let mut rows = Vec::with_capacity(header.record_count);
    for _ in 0..header.record_count {
        let _edge_ordinal = read_u64_from_bytes(path, &bytes, &mut offset)?;
        let from_ordinal = read_u64_from_bytes(path, &bytes, &mut offset)? as usize;
        let to_ordinal = read_u64_from_bytes(path, &bytes, &mut offset)? as usize;
        let kind = read_u8_from_bytes(path, &bytes, &mut offset)?;
        skip_optional_str_in_bytes(path, &bytes, &mut offset)?;
        rows.push(TraceBinaryEdgeRow {
            from_ordinal,
            to_ordinal,
            kind,
        });
    }
    ensure_no_trailing_bytes(path, bytes.len(), offset)?;
    Ok(rows)
}

#[allow(dead_code)]
fn read_cfg_link_table(path: &Path) -> Result<Vec<TraceBinaryCfgLinkRow>, TraceGraphError> {
    let bytes = fs::read(path).map_err(|source| TraceGraphError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let header = read_binary_header(
        path,
        &bytes,
        TRACE_CFG_LINK_RECORD_KIND,
        trace_binary_schema_hash(TRACE_CFG_LINK_TABLE_SCHEMA),
    )?;
    if header.record_size != TRACE_CFG_LINK_RECORD_SIZE {
        return Err(TraceGraphError::InvalidArtifact(format!(
            "unexpected cfg link record size at {}",
            path.display()
        )));
    }
    let mut offset = TRACE_BINARY_HEADER_LEN;
    let mut rows = Vec::with_capacity(header.record_count);
    for _ in 0..header.record_count {
        rows.push(TraceBinaryCfgLinkRow {
            cfg_element_ordinal: read_u64_from_bytes(path, &bytes, &mut offset)?,
            cfg_block_ordinal: read_u64_from_bytes(path, &bytes, &mut offset)?,
            function_ordinal: read_u64_from_bytes(path, &bytes, &mut offset)?,
            tu_id_or_unknown: read_u64_from_bytes(path, &bytes, &mut offset)?,
            source_file_hash_ordinal: read_u64_from_bytes(path, &bytes, &mut offset)?,
            line: read_u32_from_bytes(path, &bytes, &mut offset)?,
            column: read_u32_from_bytes(path, &bytes, &mut offset)?,
            flags: read_u32_from_bytes(path, &bytes, &mut offset)?,
        });
    }
    ensure_no_trailing_bytes(path, bytes.len(), offset)?;
    Ok(rows)
}

#[allow(dead_code)]
fn read_callsite_table(path: &Path) -> Result<Vec<TraceBinaryCallsiteRow>, TraceGraphError> {
    let bytes = fs::read(path).map_err(|source| TraceGraphError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let header = read_binary_header(
        path,
        &bytes,
        TRACE_CALLSITE_RECORD_KIND,
        trace_binary_schema_hash(TRACE_CALLSITE_TABLE_SCHEMA),
    )?;
    if header.record_size != TRACE_CALLSITE_RECORD_SIZE {
        return Err(TraceGraphError::InvalidArtifact(format!(
            "unexpected callsite record size at {}",
            path.display()
        )));
    }
    let mut offset = TRACE_BINARY_HEADER_LEN;
    let mut rows = Vec::with_capacity(header.record_count);
    for _ in 0..header.record_count {
        rows.push(TraceBinaryCallsiteRow {
            callsite_ordinal: read_u64_from_bytes(path, &bytes, &mut offset)?,
            cfg_element_ordinal: read_u64_from_bytes(path, &bytes, &mut offset)?,
            function_ordinal: read_u64_from_bytes(path, &bytes, &mut offset)?,
            tu_id_or_unknown: read_u64_from_bytes(path, &bytes, &mut offset)?,
            arg_start: read_u64_from_bytes(path, &bytes, &mut offset)?,
            arg_count: read_u32_from_bytes(path, &bytes, &mut offset)?,
            resolution_start: read_u64_from_bytes(path, &bytes, &mut offset)?,
            resolution_count: read_u32_from_bytes(path, &bytes, &mut offset)?,
            flags: read_u32_from_bytes(path, &bytes, &mut offset)?,
        });
    }
    ensure_no_trailing_bytes(path, bytes.len(), offset)?;
    Ok(rows)
}

#[allow(dead_code)]
fn read_call_argument_table(
    path: &Path,
) -> Result<Vec<TraceBinaryCallArgumentRow>, TraceGraphError> {
    let bytes = fs::read(path).map_err(|source| TraceGraphError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let header = read_binary_header(
        path,
        &bytes,
        TRACE_CALL_ARGUMENT_RECORD_KIND,
        trace_binary_schema_hash(TRACE_CALL_ARGUMENT_TABLE_SCHEMA),
    )?;
    if header.record_size != TRACE_CALL_ARGUMENT_RECORD_SIZE {
        return Err(TraceGraphError::InvalidArtifact(format!(
            "unexpected call argument record size at {}",
            path.display()
        )));
    }
    let mut offset = TRACE_BINARY_HEADER_LEN;
    let mut rows = Vec::with_capacity(header.record_count);
    for _ in 0..header.record_count {
        rows.push(TraceBinaryCallArgumentRow {
            callsite_ordinal: read_u64_from_bytes(path, &bytes, &mut offset)?,
            arg_index: read_u32_from_bytes(path, &bytes, &mut offset)?,
            occurrence_ordinal: read_u64_from_bytes(path, &bytes, &mut offset)?,
            flags: read_u32_from_bytes(path, &bytes, &mut offset)?,
        });
    }
    ensure_no_trailing_bytes(path, bytes.len(), offset)?;
    Ok(rows)
}

#[allow(dead_code)]
fn read_call_resolution_table(
    path: &Path,
) -> Result<Vec<TraceBinaryCallResolutionRow>, TraceGraphError> {
    let bytes = fs::read(path).map_err(|source| TraceGraphError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let header = read_binary_header(
        path,
        &bytes,
        TRACE_CALL_RESOLUTION_RECORD_KIND,
        trace_binary_schema_hash(TRACE_CALL_RESOLUTION_TABLE_SCHEMA),
    )?;
    if header.record_size != TRACE_CALL_RESOLUTION_RECORD_SIZE {
        return Err(TraceGraphError::InvalidArtifact(format!(
            "unexpected call resolution record size at {}",
            path.display()
        )));
    }
    let mut offset = TRACE_BINARY_HEADER_LEN;
    let mut rows = Vec::with_capacity(header.record_count);
    for _ in 0..header.record_count {
        rows.push(TraceBinaryCallResolutionRow {
            callsite_ordinal: read_u64_from_bytes(path, &bytes, &mut offset)?,
            target_kind: read_u32_from_bytes(path, &bytes, &mut offset)?,
            target_ordinal: read_u64_from_bytes(path, &bytes, &mut offset)?,
            reason: read_u32_from_bytes(path, &bytes, &mut offset)?,
            flags: read_u32_from_bytes(path, &bytes, &mut offset)?,
        });
    }
    ensure_no_trailing_bytes(path, bytes.len(), offset)?;
    Ok(rows)
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
struct TraceBinaryHeader {
    format_version: u32,
    record_kind: u32,
    record_size: u32,
    record_count: usize,
    endianness: u32,
    schema_hash: [u8; 32],
    payload_sha256: [u8; 32],
}

fn read_binary_header(
    path: &Path,
    bytes: &[u8],
    expected_record_kind: u32,
    expected_schema_hash: [u8; 32],
) -> Result<TraceBinaryHeader, TraceGraphError> {
    if bytes.len() < TRACE_BINARY_HEADER_LEN || &bytes[..4] != TRACE_BINARY_MAGIC {
        return Err(TraceGraphError::InvalidArtifact(format!(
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
        return Err(TraceGraphError::InvalidArtifact(format!(
            "unsupported trace binary table version {} at {}",
            format_version,
            path.display()
        )));
    }
    if record_kind != expected_record_kind {
        return Err(TraceGraphError::InvalidArtifact(format!(
            "unexpected trace binary table record kind {} at {}",
            record_kind,
            path.display()
        )));
    }
    if endianness != TRACE_BINARY_ENDIAN_LITTLE {
        return Err(TraceGraphError::InvalidArtifact(format!(
            "unsupported trace binary table endianness {} at {}",
            endianness,
            path.display()
        )));
    }
    if schema_hash != expected_schema_hash {
        return Err(TraceGraphError::InvalidArtifact(format!(
            "trace binary table schema hash mismatch at {}",
            path.display()
        )));
    }
    let actual_payload = Sha256::digest(&bytes[TRACE_BINARY_HEADER_LEN..]);
    if payload_sha256.as_slice() != actual_payload.as_slice() {
        return Err(TraceGraphError::InvalidArtifact(format!(
            "trace binary table payload hash mismatch at {}",
            path.display()
        )));
    }
    Ok(TraceBinaryHeader {
        format_version,
        record_kind,
        record_size,
        record_count,
        endianness,
        schema_hash,
        payload_sha256,
    })
}

fn read_u8_from_bytes(
    path: &Path,
    bytes: &[u8],
    offset: &mut usize,
) -> Result<u8, TraceGraphError> {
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
) -> Result<u32, TraceGraphError> {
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
) -> Result<u64, TraceGraphError> {
    if *offset + 8 > bytes.len() {
        return Err(truncated_trace_table(path));
    }
    let mut value = [0_u8; 8];
    value.copy_from_slice(&bytes[*offset..*offset + 8]);
    *offset += 8;
    Ok(u64::from_le_bytes(value))
}

fn read_32_bytes(
    path: &Path,
    bytes: &[u8],
    offset: &mut usize,
) -> Result<[u8; 32], TraceGraphError> {
    if *offset + 32 > bytes.len() {
        return Err(truncated_trace_table(path));
    }
    let mut value = [0_u8; 32];
    value.copy_from_slice(&bytes[*offset..*offset + 32]);
    *offset += 32;
    Ok(value)
}

fn skip_str_in_bytes(path: &Path, bytes: &[u8], offset: &mut usize) -> Result<(), TraceGraphError> {
    let len = read_u32_from_bytes(path, bytes, offset)? as usize;
    if *offset + len > bytes.len() {
        return Err(truncated_trace_table(path));
    }
    *offset += len;
    Ok(())
}

fn skip_optional_str_in_bytes(
    path: &Path,
    bytes: &[u8],
    offset: &mut usize,
) -> Result<(), TraceGraphError> {
    match read_u8_from_bytes(path, bytes, offset)? {
        0 => Ok(()),
        1 => skip_str_in_bytes(path, bytes, offset),
        _ => Err(TraceGraphError::InvalidArtifact(format!(
            "bad optional string tag in trace binary table at {}",
            path.display()
        ))),
    }
}

fn ensure_no_trailing_bytes(path: &Path, len: usize, offset: usize) -> Result<(), TraceGraphError> {
    if offset != len {
        return Err(TraceGraphError::InvalidArtifact(format!(
            "trailing bytes in trace binary table at {}",
            path.display()
        )));
    }
    Ok(())
}

fn truncated_trace_table(path: &Path) -> TraceGraphError {
    TraceGraphError::InvalidArtifact(format!(
        "truncated trace binary table at {}",
        path.display()
    ))
}

fn write_trace_failure(
    request: &TraceGraphRequest,
    outputs: &TraceGraphOutputPaths,
    input_program_graph_manifest_sha256: String,
    mut phase_timings: Vec<TraceGraphPhaseTiming>,
    diagnostics: Vec<TraceGraphDiagnostic>,
) -> Result<TraceGraphOutput, TraceGraphError> {
    let phase_started = Instant::now();
    let diagnostics_stats = write_diagnostics(&outputs.diagnostics, &diagnostics)?;
    phase_timings.push(TraceGraphPhaseTiming::from_elapsed(
        "write_diagnostics",
        phase_started,
    ));
    let mut output_artifacts = BTreeMap::new();
    insert_artifact("diagnostics", diagnostics_stats, &mut output_artifacts);
    let output_stats = output_stats_from_artifacts(&output_artifacts);
    let compact_artifact_bytes = compact_stat_subset(&output_stats.bytes);
    let compact_artifact_sha256 = compact_stat_subset(&output_stats.sha256);
    let compact_row_counts = compact_stat_subset(&output_stats.rows);
    let compact_phase_timings = BTreeMap::from([(
        "total_ms".to_string(),
        phase_timings
            .iter()
            .map(|timing| timing.duration_ms)
            .sum::<u64>(),
    )]);
    let manifest = TraceGraphManifest {
        schema_version: TRACE_GRAPH_SCHEMA_VERSION,
        graph_type: "compiler_verified_trace_graph".to_string(),
        output_mode: "compact".to_string(),
        status: TraceGraphStatus::Failed,
        failure_reason: diagnostics
            .first()
            .map(|diagnostic| diagnostic.message.clone()),
        input_program_graph_manifest: request.program_graph_manifest.clone(),
        input_program_graph_manifest_sha256,
        outputs: outputs.clone(),
        trace_compact_manifest: Some(outputs.compact.manifest.clone()),
        full_trace_jsonl_emitted: false,
        trace_keysets_emitted: request.emit_keysets,
        node_count: 0,
        edge_count: 0,
        function_count: 0,
        cfg_block_count: 0,
        cfg_element_count: 0,
        occurrence_count: 0,
        callsite_count: 0,
        callee_boundary_count: 0,
        callee_boundary_by_reason: BTreeMap::new(),
        blocking_defect_count: diagnostics.len(),
        unanchored_component_count: 0,
        diagnostics_count: diagnostics.len(),
        integrity: TraceGraphIntegritySummary::default(),
        used_artifacts: BTreeMap::new(),
        phase_timings,
        artifact_bytes: output_stats.bytes,
        artifact_sha256: output_stats.sha256,
        row_counts: output_stats.rows,
        compact_artifact_bytes,
        compact_artifact_sha256,
        compact_row_counts,
        compact_phase_timings,
    };
    write_json_pretty(&outputs.manifest, &manifest)?;
    Err(TraceGraphError::Gate { diagnostics })
}

fn used_artifact_info(
    program_artifacts: &ProgramGraphTraceArtifacts,
    verified_artifacts: &VerifiedTraceArtifacts,
) -> Result<BTreeMap<String, TraceGraphArtifactInfo>, TraceGraphError> {
    let mut artifacts = BTreeMap::new();
    for (key, path, expected_sha) in [
        (
            "function_index",
            program_artifacts.function_index.as_path(),
            None,
        ),
        ("cfg_index", program_artifacts.cfg_index.as_path(), None),
        (
            "occurrence_id_table",
            program_artifacts.occurrence_id_table.as_path(),
            None,
        ),
        (
            "occurrence_trace_rows",
            program_artifacts.occurrence_trace_rows.as_path(),
            None,
        ),
        (
            "sealed_cfg_edges",
            verified_artifacts.cfg_edges.path.as_path(),
            Some(verified_artifacts.cfg_edges.sha256.as_str()),
        ),
        (
            "sealed_cfg_elements",
            verified_artifacts.cfg_elements.path.as_path(),
            Some(verified_artifacts.cfg_elements.sha256.as_str()),
        ),
        (
            "sealed_call_facts",
            verified_artifacts.call_facts.path.as_path(),
            Some(verified_artifacts.call_facts.sha256.as_str()),
        ),
        (
            "sealed_flow_edges",
            verified_artifacts.flow_edges.path.as_path(),
            Some(verified_artifacts.flow_edges.sha256.as_str()),
        ),
    ] {
        let stats = file_stats(path)?;
        artifacts.insert(
            key.to_string(),
            TraceGraphArtifactInfo {
                path: path.to_path_buf(),
                sha256: expected_sha
                    .map(str::to_string)
                    .unwrap_or_else(|| stats.sha256.clone()),
                sha256_kind: "file_sha256".to_string(),
                bytes: stats.bytes,
                row_count: if path.extension().and_then(|extension| extension.to_str())
                    == Some("jsonl")
                {
                    Some(stats.rows)
                } else {
                    None
                },
            },
        );
    }
    Ok(artifacts)
}

impl TraceFactTables {
    fn read(artifacts: &ProgramGraphTraceArtifacts) -> Result<Self, TraceGraphError> {
        let id_table = read_occurrence_id_table(&artifacts.occurrence_id_table)?;
        let occurrence_ordinals = id_table
            .iter()
            .enumerate()
            .map(|(ordinal, occurrence_id)| (occurrence_id.clone(), ordinal))
            .collect::<HashMap<_, _>>();
        let mut functions = BTreeMap::new();
        let mut function_by_usr = HashMap::new();
        for function in read_jsonl_typed::<FunctionIndexRow>(&artifacts.function_index)? {
            let Some(function_id) = function.function_id.clone() else {
                continue;
            };
            if let Some(usr) = function.usr.as_deref() {
                function_by_usr.insert(usr.to_string(), function_id.clone());
            }
            functions.insert(function_id, function);
        }

        let mut cfg_blocks = BTreeMap::new();
        for block in read_jsonl_typed::<CfgIndexRow>(&artifacts.cfg_index)? {
            if block.kind.as_deref().is_some_and(|kind| kind != "block") {
                continue;
            }
            let Some(block_id) = block.block_id.clone() else {
                continue;
            };
            cfg_blocks.insert(block_id, block);
        }

        let function_count = functions.len();
        let cfg_block_count = cfg_blocks.len();
        Ok(Self {
            functions,
            function_by_usr,
            cfg_blocks,
            occurrence_ordinals,
            occurrence_trace_rows: artifacts.occurrence_trace_rows.clone(),
            function_count,
            cfg_block_count,
        })
    }
}

fn read_occurrence_id_table(path: &Path) -> Result<Vec<String>, TraceGraphError> {
    const MAGIC: &[u8; 8] = b"PGOIDT1\0";
    let mut bytes = Vec::new();
    fs::File::open(path)
        .map_err(|source| TraceGraphError::Io {
            path: path.to_path_buf(),
            source,
        })?
        .read_to_end(&mut bytes)
        .map_err(|source| TraceGraphError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    let header_len = MAGIC.len() + 8;
    if bytes.len() < header_len || &bytes[..MAGIC.len()] != MAGIC {
        return Err(TraceGraphError::InvalidArtifact(format!(
            "bad occurrence id table magic at {}",
            path.display()
        )));
    }
    let mut count_bytes = [0_u8; 8];
    count_bytes.copy_from_slice(&bytes[MAGIC.len()..header_len]);
    let count = u64::from_le_bytes(count_bytes) as usize;
    let mut offset = header_len;
    let mut values = Vec::with_capacity(count);
    for _ in 0..count {
        if offset + 4 > bytes.len() {
            return Err(TraceGraphError::InvalidArtifact(format!(
                "truncated occurrence id table at {}",
                path.display()
            )));
        }
        let mut len_bytes = [0_u8; 4];
        len_bytes.copy_from_slice(&bytes[offset..offset + 4]);
        offset += 4;
        let len = u32::from_le_bytes(len_bytes) as usize;
        if offset + len > bytes.len() {
            return Err(TraceGraphError::InvalidArtifact(format!(
                "bad occurrence id table row length at {}",
                path.display()
            )));
        }
        let value = std::str::from_utf8(&bytes[offset..offset + len])
            .map_err(|source| TraceGraphError::InvalidArtifact(source.to_string()))?
            .to_string();
        offset += len;
        values.push(value);
    }
    if offset != bytes.len() {
        return Err(TraceGraphError::InvalidArtifact(format!(
            "trailing bytes in occurrence id table at {}",
            path.display()
        )));
    }
    Ok(values)
}

fn callee_boundary_reason(callee_usr: Option<&str>, callee_name: Option<&str>) -> &'static str {
    if callee_usr.is_none_or(str::is_empty) {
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

fn call_resolution_reason_code(reason: &str) -> u32 {
    match reason {
        "missing_callee_usr" => TRACE_CALL_REASON_MISSING_CALLEE_USR,
        "builtin_or_intrinsic" => TRACE_CALL_REASON_BUILTIN_OR_INTRINSIC,
        "stdlib_or_template_like" => TRACE_CALL_REASON_STDLIB_OR_TEMPLATE_LIKE,
        "external_or_unindexed" => TRACE_CALL_REASON_EXTERNAL_OR_UNINDEXED,
        _ => TRACE_CALL_REASON_EXTERNAL_OR_UNINDEXED,
    }
}

fn source_start_line_column(range: Option<&Value>) -> (Option<u32>, Option<u32>) {
    let Some(range) = range else {
        return (None, None);
    };
    let line = range
        .get("start")
        .and_then(|start| start.get("line"))
        .and_then(Value::as_u64)
        .and_then(|value| u32::try_from(value).ok());
    let column = range
        .get("start")
        .and_then(|start| start.get("column"))
        .and_then(Value::as_u64)
        .and_then(|value| u32::try_from(value).ok());
    (line, column)
}

fn stable_u64_from_str(value: &str) -> u64 {
    let digest = Sha256::digest(value.as_bytes());
    let mut bytes = [0_u8; 8];
    bytes.copy_from_slice(&digest[..8]);
    u64::from_le_bytes(bytes)
}

fn boundary_key(
    reason: &str,
    callee_usr: Option<&str>,
    callee_name: Option<&str>,
    call_id: &str,
) -> String {
    format!(
        "{}\0{}\0{}",
        reason,
        callee_usr.unwrap_or_default(),
        callee_name.unwrap_or(call_id)
    )
}

fn boundary_node_id(key: &str, fallback_index: usize) -> String {
    let digest = Sha256::digest(key.as_bytes());
    let short = format!("{:x}", digest);
    format!(
        "callee_boundary:{}",
        short.get(..16).unwrap_or(&fallback_index.to_string())
    )
}

fn function_node_id(function_id: &str) -> String {
    format!("function:{function_id}")
}

fn cfg_block_node_id(block_id: &str) -> String {
    format!("cfg_block:{block_id}")
}

fn cfg_element_node_id(element_id: &str) -> String {
    format!("cfg_element:{element_id}")
}

fn occurrence_node_id(ordinal: usize) -> String {
    format!("occurrence:{ordinal}")
}

fn callsite_node_id(call_id: &str) -> String {
    format!("callsite:{call_id}")
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T, TraceGraphError> {
    let contents = fs::read_to_string(path).map_err(|source| TraceGraphError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    serde_json::from_str(&contents).map_err(|source| TraceGraphError::Json {
        path: path.to_path_buf(),
        source,
    })
}

fn read_jsonl_typed<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<Vec<T>, TraceGraphError> {
    let mut values = Vec::new();
    for_each_jsonl_typed(path, |value| {
        values.push(value);
        Ok(())
    })?;
    Ok(values)
}

fn for_each_jsonl_typed<T, F>(path: &Path, mut visit: F) -> Result<(), TraceGraphError>
where
    T: for<'de> Deserialize<'de>,
    F: FnMut(T) -> Result<(), TraceGraphError>,
{
    let file = fs::File::open(path).map_err(|source| TraceGraphError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let reader = BufReader::new(file);
    for (index, line) in reader.lines().enumerate() {
        let line = line.map_err(|source| TraceGraphError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        if line.trim().is_empty() {
            continue;
        }
        let value = serde_json::from_str(&line).map_err(|source| TraceGraphError::Json {
            path: PathBuf::from(format!("{}:{}", path.display(), index + 1)),
            source,
        })?;
        visit(value)?;
    }
    Ok(())
}

fn write_json_pretty<T: Serialize>(path: &Path, value: &T) -> Result<(), TraceGraphError> {
    write_json_pretty_with_stats(path, value).map(|_| ())
}

fn write_json_pretty_with_stats<T: Serialize>(
    path: &Path,
    value: &T,
) -> Result<TraceGraphArtifactInfo, TraceGraphError> {
    let json = serde_json::to_string_pretty(value).map_err(TraceGraphError::JsonValue)?;
    let bytes = json.as_bytes();
    let sha256 = format!("{:x}", Sha256::digest(bytes));
    fs::write(path, bytes).map_err(|source| TraceGraphError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(TraceGraphArtifactInfo {
        path: path.to_path_buf(),
        sha256,
        sha256_kind: "file_sha256".to_string(),
        bytes: bytes.len() as u64,
        row_count: None,
    })
}

fn remove_file_if_exists(path: &Path) -> Result<(), TraceGraphError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(TraceGraphError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}

fn trace_compact_writer(path: &Path) -> Result<BufWriter<fs::File>, TraceGraphError> {
    let file = fs::File::create(path).map_err(|source| TraceGraphError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(BufWriter::with_capacity(TRACE_COMPACT_BUF_CAPACITY, file))
}

fn write_diagnostics(
    path: &Path,
    diagnostics: &[TraceGraphDiagnostic],
) -> Result<TraceGraphArtifactInfo, TraceGraphError> {
    let mut file = trace_compact_writer(path)?;
    let mut hasher = Sha256::new();
    let mut bytes = 0_u64;
    for diagnostic in diagnostics {
        let mut line = serde_json::to_vec(diagnostic).map_err(TraceGraphError::JsonValue)?;
        line.push(b'\n');
        hasher.update(&line);
        bytes += line.len() as u64;
        file.write_all(&line)
            .map_err(|source| TraceGraphError::Io {
                path: path.to_path_buf(),
                source,
            })?;
    }
    file.flush().map_err(|source| TraceGraphError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(TraceGraphArtifactInfo {
        path: path.to_path_buf(),
        sha256: format!("{:x}", hasher.finalize()),
        sha256_kind: "file_sha256".to_string(),
        bytes,
        row_count: Some(diagnostics.len()),
    })
}

fn file_sha256(path: &Path) -> Result<String, TraceGraphError> {
    Ok(file_stats(path)?.sha256)
}

fn output_stats_from_artifacts(
    artifacts: &BTreeMap<String, TraceGraphArtifactInfo>,
) -> TraceOutputStats {
    let mut bytes = BTreeMap::new();
    let mut rows = BTreeMap::new();
    let mut sha256 = BTreeMap::new();
    for (key, artifact) in artifacts {
        bytes.insert(key.clone(), artifact.bytes);
        if let Some(row_count) = artifact.row_count {
            rows.insert(key.clone(), row_count);
        }
        sha256.insert(key.clone(), artifact.sha256.clone());
    }
    TraceOutputStats {
        bytes,
        rows,
        sha256,
    }
}

fn compact_stat_subset<T: Clone>(stats: &BTreeMap<String, T>) -> BTreeMap<String, T> {
    const COMPACT_KEYS: &[&str] = &[
        "trace_compact_manifest",
        "node_keyset_sha256",
        "edge_keyset_sha256",
        "cfg_link_keyset_sha256",
        "node_table_bin",
        "edge_table_bin",
        "cfg_link_table_bin",
        "callsite_table_bin",
        "call_argument_table_bin",
        "call_resolution_table_bin",
        "occurrence_trace_index",
        "callsite_trace_index",
        "boundary_index",
        "cfg_link_index",
    ];
    COMPACT_KEYS
        .iter()
        .filter_map(|key| {
            stats
                .get(*key)
                .cloned()
                .map(|value| ((*key).to_string(), value))
        })
        .collect()
}

fn file_stats(path: &Path) -> Result<FileStats, TraceGraphError> {
    let file = fs::File::open(path).map_err(|source| TraceGraphError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut reader = BufReader::new(file);
    let mut hasher = Sha256::new();
    let mut bytes = 0_u64;
    let mut rows = 0_usize;
    let mut buffer = Vec::with_capacity(1024 * 64);
    loop {
        buffer.clear();
        let read = reader
            .read_until(b'\n', &mut buffer)
            .map_err(|source| TraceGraphError::Io {
                path: path.to_path_buf(),
                source,
            })?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer);
        bytes += read as u64;
        if !buffer.iter().all(|byte| byte.is_ascii_whitespace()) {
            rows += 1;
        }
    }
    Ok(FileStats {
        bytes,
        rows,
        sha256: format!("{:x}", hasher.finalize()),
    })
}

#[allow(dead_code)]
fn read_binary_table_count(
    path: &Path,
    expected_record_kind: u32,
    expected_schema_hash: [u8; 32],
) -> Result<usize, TraceGraphError> {
    let bytes = fs::read(path).map_err(|source| TraceGraphError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let header = read_binary_header(path, &bytes, expected_record_kind, expected_schema_hash)?;
    if header.record_size != TRACE_BINARY_VARIABLE_RECORD_SIZE {
        let expected_len = TRACE_BINARY_HEADER_LEN
            .checked_add(
                header
                    .record_count
                    .checked_mul(header.record_size as usize)
                    .ok_or_else(|| {
                        TraceGraphError::InvalidArtifact(format!(
                            "trace binary table record count overflows at {}",
                            path.display()
                        ))
                    })?,
            )
            .ok_or_else(|| {
                TraceGraphError::InvalidArtifact(format!(
                    "trace binary table length overflows at {}",
                    path.display()
                ))
            })?;
        if bytes.len() != expected_len {
            return Err(TraceGraphError::InvalidArtifact(format!(
                "trace binary table record_count does not match byte length at {}",
                path.display()
            )));
        }
    }
    Ok(header.record_count)
}

struct JsonlSink {
    path: PathBuf,
    file: BufWriter<fs::File>,
    count: usize,
    bytes: u64,
    hasher: Sha256,
    error: Option<TraceGraphError>,
}

impl JsonlSink {
    fn create(path: &Path) -> Result<Self, TraceGraphError> {
        Ok(Self {
            path: path.to_path_buf(),
            file: trace_compact_writer(path)?,
            count: 0,
            bytes: 0,
            hasher: Sha256::new(),
            error: None,
        })
    }

    fn push(&mut self, value: Value) {
        if self.error.is_some() {
            return;
        }
        let mut line = match serde_json::to_vec(&value) {
            Ok(line) => line,
            Err(source) => {
                self.error = Some(TraceGraphError::JsonValue(source));
                return;
            }
        };
        line.push(b'\n');
        self.hasher.update(&line);
        self.bytes += line.len() as u64;
        if let Err(source) = self.file.write_all(&line) {
            self.error = Some(TraceGraphError::Io {
                path: self.path.clone(),
                source,
            });
            return;
        }
        self.count += 1;
    }

    fn finish(mut self) -> Result<TraceGraphArtifactInfo, TraceGraphError> {
        if let Some(error) = self.error {
            Err(error)
        } else {
            self.file.flush().map_err(|source| TraceGraphError::Io {
                path: self.path.clone(),
                source,
            })?;
            Ok(TraceGraphArtifactInfo {
                path: self.path,
                sha256: format!("{:x}", self.hasher.finalize()),
                sha256_kind: "file_sha256".to_string(),
                bytes: self.bytes,
                row_count: Some(self.count),
            })
        }
    }
}

struct FixedTraceTableSink {
    path: PathBuf,
    file: BufWriter<fs::File>,
    count: usize,
    payload_bytes: u64,
    payload_hasher: Sha256,
    record_kind: u32,
    record_kind_name: &'static str,
    record_size: u32,
    schema_hash: [u8; 32],
    schema: &'static str,
    derived_from: Vec<String>,
    error: Option<TraceGraphError>,
}

impl FixedTraceTableSink {
    fn create(
        path: &Path,
        record_kind: u32,
        record_kind_name: &'static str,
        record_size: u32,
        schema: &'static str,
        derived_from: Vec<String>,
    ) -> Result<Self, TraceGraphError> {
        let mut file = trace_compact_writer(path)?;
        let schema_hash = trace_binary_schema_hash(schema);
        write_trace_binary_header(
            &mut file,
            path,
            record_kind,
            record_size,
            0,
            schema_hash,
            [0_u8; 32],
        )?;
        Ok(Self {
            path: path.to_path_buf(),
            file,
            count: 0,
            payload_bytes: 0,
            payload_hasher: Sha256::new(),
            record_kind,
            record_kind_name,
            record_size,
            schema_hash,
            schema,
            derived_from,
            error: None,
        })
    }

    fn push_row(&mut self, row: Vec<u8>) {
        if self.error.is_some() {
            return;
        }
        if row.len() != self.record_size as usize {
            self.error = Some(TraceGraphError::InvalidArtifact(format!(
                "trace binary row size mismatch for {}: expected {}, got {}",
                self.path.display(),
                self.record_size,
                row.len()
            )));
            return;
        }
        self.payload_hasher.update(&row);
        self.payload_bytes += row.len() as u64;
        if let Err(source) = self.file.write_all(&row) {
            self.error = Some(TraceGraphError::Io {
                path: self.path.clone(),
                source,
            });
            return;
        }
        self.count += 1;
    }

    fn finish(mut self) -> Result<TraceBinaryArtifactStats, TraceGraphError> {
        if let Some(error) = self.error {
            return Err(error);
        }
        self.file.flush().map_err(|source| TraceGraphError::Io {
            path: self.path.clone(),
            source,
        })?;
        let mut file = self
            .file
            .into_inner()
            .map_err(|source| TraceGraphError::Io {
                path: self.path.clone(),
                source: source.into_error(),
            })?;
        let payload_sha256 = self.payload_hasher.finalize();
        let mut payload_hash = [0_u8; 32];
        payload_hash.copy_from_slice(&payload_sha256);
        let final_header = trace_binary_header_bytes(
            &self.path,
            self.record_kind,
            self.record_size,
            self.count as u64,
            self.schema_hash,
            payload_hash,
        )?;
        file.seek(SeekFrom::Start(0))
            .map_err(|source| TraceGraphError::Io {
                path: self.path.clone(),
                source,
            })?;
        file.write_all(&final_header)
            .map_err(|source| TraceGraphError::Io {
                path: self.path.clone(),
                source,
            })?;
        let payload_sha256 = hex_bytes(&payload_hash);
        Ok(TraceBinaryArtifactStats {
            artifact: TraceGraphArtifactInfo {
                path: self.path.clone(),
                sha256: payload_sha256.clone(),
                sha256_kind: "payload_sha256".to_string(),
                bytes: TRACE_BINARY_HEADER_LEN as u64 + self.payload_bytes,
                row_count: Some(self.count),
            },
            table: TraceBinaryTableInfo {
                path: self.path,
                format_version: TRACE_BINARY_FORMAT_VERSION,
                record_kind: self.record_kind,
                record_kind_name: self.record_kind_name.to_string(),
                record_size: self.record_size,
                record_count: self.count,
                endianness: "little".to_string(),
                endianness_code: TRACE_BINARY_ENDIAN_LITTLE,
                schema_hash: hex_bytes(&trace_binary_schema_hash(self.schema)),
                header_sha256: format!("{:x}", Sha256::digest(&final_header)),
                payload_sha256,
                derived_from: self.derived_from,
            },
        })
    }
}

struct TraceNodeTableSink {
    path: PathBuf,
    file: BufWriter<fs::File>,
    count: usize,
    payload_bytes: u64,
    payload_hasher: Sha256,
    error: Option<TraceGraphError>,
}

struct TraceNodeTableRecord<'a> {
    ordinal: usize,
    kind: &'a str,
    node_id: &'a str,
    primary_id: Option<&'a str>,
}

impl TraceNodeTableSink {
    fn create(path: &Path) -> Result<Self, TraceGraphError> {
        let mut file = trace_compact_writer(path)?;
        write_trace_binary_header(
            &mut file,
            path,
            TRACE_NODE_RECORD_KIND,
            TRACE_BINARY_VARIABLE_RECORD_SIZE,
            0,
            trace_binary_schema_hash(TRACE_NODE_TABLE_SCHEMA),
            [0_u8; 32],
        )?;
        Ok(Self {
            path: path.to_path_buf(),
            file,
            count: 0,
            payload_bytes: 0,
            payload_hasher: Sha256::new(),
            error: None,
        })
    }

    fn push(&mut self, record: TraceNodeTableRecord<'_>) {
        if self.error.is_some() {
            return;
        }
        let mut row = Vec::new();
        if let Err(error) = write_u64(&mut row, &self.path, record.ordinal as u64)
            .and_then(|_| write_u8(&mut row, &self.path, trace_node_kind_code(record.kind)))
            .and_then(|_| write_str(&mut row, &self.path, record.node_id))
            .and_then(|_| write_optional_str(&mut row, &self.path, record.primary_id))
            .and_then(|_| {
                self.payload_hasher.update(&row);
                self.file
                    .write_all(&row)
                    .map_err(|source| TraceGraphError::Io {
                        path: self.path.clone(),
                        source,
                    })
            })
        {
            self.error = Some(error);
            return;
        }
        self.payload_bytes += row.len() as u64;
        self.count += 1;
    }

    fn finish(mut self) -> Result<TraceBinaryArtifactStats, TraceGraphError> {
        if let Some(error) = self.error {
            return Err(error);
        }
        self.file.flush().map_err(|source| TraceGraphError::Io {
            path: self.path.clone(),
            source,
        })?;
        let mut file = self
            .file
            .into_inner()
            .map_err(|source| TraceGraphError::Io {
                path: self.path.clone(),
                source: source.into_error(),
            })?;
        let payload_sha256 = self.payload_hasher.finalize();
        let mut payload_hash = [0_u8; 32];
        payload_hash.copy_from_slice(&payload_sha256);
        let schema_hash = trace_binary_schema_hash(TRACE_NODE_TABLE_SCHEMA);
        let final_header = trace_binary_header_bytes(
            &self.path,
            TRACE_NODE_RECORD_KIND,
            TRACE_BINARY_VARIABLE_RECORD_SIZE,
            self.count as u64,
            schema_hash,
            payload_hash,
        )?;
        file.seek(SeekFrom::Start(0))
            .map_err(|source| TraceGraphError::Io {
                path: self.path.clone(),
                source,
            })?;
        file.write_all(&final_header)
            .map_err(|source| TraceGraphError::Io {
                path: self.path.clone(),
                source,
            })?;
        let payload_sha256 = hex_bytes(&payload_hash);
        Ok(TraceBinaryArtifactStats {
            artifact: TraceGraphArtifactInfo {
                path: self.path.clone(),
                sha256: payload_sha256.clone(),
                sha256_kind: "payload_sha256".to_string(),
                bytes: TRACE_BINARY_HEADER_LEN as u64 + self.payload_bytes,
                row_count: Some(self.count),
            },
            table: TraceBinaryTableInfo {
                path: self.path,
                format_version: TRACE_BINARY_FORMAT_VERSION,
                record_kind: TRACE_NODE_RECORD_KIND,
                record_kind_name: "trace_node".to_string(),
                record_size: TRACE_BINARY_VARIABLE_RECORD_SIZE,
                record_count: self.count,
                endianness: "little".to_string(),
                endianness_code: TRACE_BINARY_ENDIAN_LITTLE,
                schema_hash: hex_bytes(&schema_hash),
                header_sha256: format!("{:x}", Sha256::digest(&final_header)),
                payload_sha256,
                derived_from: vec![
                    "function_index".to_string(),
                    "cfg_index".to_string(),
                    "sealed_cfg_elements".to_string(),
                    "occurrence_trace_rows".to_string(),
                    "sealed_call_facts".to_string(),
                ],
            },
        })
    }
}

struct TraceEdgeTableSink {
    path: PathBuf,
    file: BufWriter<fs::File>,
    count: usize,
    payload_bytes: u64,
    payload_hasher: Sha256,
    error: Option<TraceGraphError>,
}

struct TraceEdgeTableRecord<'a> {
    edge_ordinal: usize,
    from_ordinal: usize,
    to_ordinal: usize,
    kind: &'a str,
    payload_ref: Option<&'a str>,
}

impl TraceEdgeTableSink {
    fn create(path: &Path) -> Result<Self, TraceGraphError> {
        let mut file = trace_compact_writer(path)?;
        write_trace_binary_header(
            &mut file,
            path,
            TRACE_EDGE_RECORD_KIND,
            TRACE_BINARY_VARIABLE_RECORD_SIZE,
            0,
            trace_binary_schema_hash(TRACE_EDGE_TABLE_SCHEMA),
            [0_u8; 32],
        )?;
        Ok(Self {
            path: path.to_path_buf(),
            file,
            count: 0,
            payload_bytes: 0,
            payload_hasher: Sha256::new(),
            error: None,
        })
    }

    fn push(&mut self, record: TraceEdgeTableRecord<'_>) {
        if self.error.is_some() {
            return;
        }
        let mut row = Vec::new();
        if let Err(error) = write_u64(&mut row, &self.path, record.edge_ordinal as u64)
            .and_then(|_| write_u64(&mut row, &self.path, record.from_ordinal as u64))
            .and_then(|_| write_u64(&mut row, &self.path, record.to_ordinal as u64))
            .and_then(|_| write_u8(&mut row, &self.path, trace_edge_kind_code(record.kind)))
            .and_then(|_| write_optional_str(&mut row, &self.path, record.payload_ref))
            .and_then(|_| {
                self.payload_hasher.update(&row);
                self.file
                    .write_all(&row)
                    .map_err(|source| TraceGraphError::Io {
                        path: self.path.clone(),
                        source,
                    })
            })
        {
            self.error = Some(error);
            return;
        }
        self.payload_bytes += row.len() as u64;
        self.count += 1;
    }

    fn finish(mut self) -> Result<TraceBinaryArtifactStats, TraceGraphError> {
        if let Some(error) = self.error {
            return Err(error);
        }
        self.file.flush().map_err(|source| TraceGraphError::Io {
            path: self.path.clone(),
            source,
        })?;
        let mut file = self
            .file
            .into_inner()
            .map_err(|source| TraceGraphError::Io {
                path: self.path.clone(),
                source: source.into_error(),
            })?;
        let payload_sha256 = self.payload_hasher.finalize();
        let mut payload_hash = [0_u8; 32];
        payload_hash.copy_from_slice(&payload_sha256);
        let schema_hash = trace_binary_schema_hash(TRACE_EDGE_TABLE_SCHEMA);
        let final_header = trace_binary_header_bytes(
            &self.path,
            TRACE_EDGE_RECORD_KIND,
            TRACE_BINARY_VARIABLE_RECORD_SIZE,
            self.count as u64,
            schema_hash,
            payload_hash,
        )?;
        file.seek(SeekFrom::Start(0))
            .map_err(|source| TraceGraphError::Io {
                path: self.path.clone(),
                source,
            })?;
        file.write_all(&final_header)
            .map_err(|source| TraceGraphError::Io {
                path: self.path.clone(),
                source,
            })?;
        let payload_sha256 = hex_bytes(&payload_hash);
        Ok(TraceBinaryArtifactStats {
            artifact: TraceGraphArtifactInfo {
                path: self.path.clone(),
                sha256: payload_sha256.clone(),
                sha256_kind: "payload_sha256".to_string(),
                bytes: TRACE_BINARY_HEADER_LEN as u64 + self.payload_bytes,
                row_count: Some(self.count),
            },
            table: TraceBinaryTableInfo {
                path: self.path,
                format_version: TRACE_BINARY_FORMAT_VERSION,
                record_kind: TRACE_EDGE_RECORD_KIND,
                record_kind_name: "trace_edge".to_string(),
                record_size: TRACE_BINARY_VARIABLE_RECORD_SIZE,
                record_count: self.count,
                endianness: "little".to_string(),
                endianness_code: TRACE_BINARY_ENDIAN_LITTLE,
                schema_hash: hex_bytes(&schema_hash),
                header_sha256: format!("{:x}", Sha256::digest(&final_header)),
                payload_sha256,
                derived_from: vec![
                    "function_index".to_string(),
                    "cfg_index".to_string(),
                    "sealed_cfg_edges".to_string(),
                    "sealed_flow_edges".to_string(),
                    "sealed_call_facts".to_string(),
                    "occurrence_id_table".to_string(),
                ],
            },
        })
    }
}

struct CfgLinkRecord {
    cfg_element_ordinal: u64,
    cfg_block_ordinal: u64,
    function_ordinal: u64,
    tu_id_or_unknown: u64,
    source_file_hash_ordinal: u64,
    line: u32,
    column: u32,
    flags: u32,
}

impl CfgLinkRecord {
    fn encode(&self, path: &Path) -> Result<Vec<u8>, TraceGraphError> {
        let mut row = Vec::with_capacity(TRACE_CFG_LINK_RECORD_SIZE as usize);
        write_u64(&mut row, path, self.cfg_element_ordinal)?;
        write_u64(&mut row, path, self.cfg_block_ordinal)?;
        write_u64(&mut row, path, self.function_ordinal)?;
        write_u64(&mut row, path, self.tu_id_or_unknown)?;
        write_u64(&mut row, path, self.source_file_hash_ordinal)?;
        write_u32(&mut row, path, self.line)?;
        write_u32(&mut row, path, self.column)?;
        write_u32(&mut row, path, self.flags)?;
        Ok(row)
    }
}

struct CallsiteRecord {
    callsite_ordinal: u64,
    cfg_element_ordinal: u64,
    function_ordinal: u64,
    tu_id_or_unknown: u64,
    arg_start: u64,
    arg_count: u32,
    resolution_start: u64,
    resolution_count: u32,
    flags: u32,
}

impl CallsiteRecord {
    fn encode(&self, path: &Path) -> Result<Vec<u8>, TraceGraphError> {
        let mut row = Vec::with_capacity(TRACE_CALLSITE_RECORD_SIZE as usize);
        write_u64(&mut row, path, self.callsite_ordinal)?;
        write_u64(&mut row, path, self.cfg_element_ordinal)?;
        write_u64(&mut row, path, self.function_ordinal)?;
        write_u64(&mut row, path, self.tu_id_or_unknown)?;
        write_u64(&mut row, path, self.arg_start)?;
        write_u32(&mut row, path, self.arg_count)?;
        write_u64(&mut row, path, self.resolution_start)?;
        write_u32(&mut row, path, self.resolution_count)?;
        write_u32(&mut row, path, self.flags)?;
        Ok(row)
    }
}

struct CallArgumentRecord {
    callsite_ordinal: u64,
    arg_index: u32,
    occurrence_ordinal: u64,
    flags: u32,
}

impl CallArgumentRecord {
    fn encode(&self, path: &Path) -> Result<Vec<u8>, TraceGraphError> {
        let mut row = Vec::with_capacity(TRACE_CALL_ARGUMENT_RECORD_SIZE as usize);
        write_u64(&mut row, path, self.callsite_ordinal)?;
        write_u32(&mut row, path, self.arg_index)?;
        write_u64(&mut row, path, self.occurrence_ordinal)?;
        write_u32(&mut row, path, self.flags)?;
        Ok(row)
    }
}

struct CallResolutionRecord {
    callsite_ordinal: u64,
    target_kind: u32,
    target_ordinal: u64,
    reason: u32,
    flags: u32,
}

impl CallResolutionRecord {
    fn encode(&self, path: &Path) -> Result<Vec<u8>, TraceGraphError> {
        let mut row = Vec::with_capacity(TRACE_CALL_RESOLUTION_RECORD_SIZE as usize);
        write_u64(&mut row, path, self.callsite_ordinal)?;
        write_u32(&mut row, path, self.target_kind)?;
        write_u64(&mut row, path, self.target_ordinal)?;
        write_u32(&mut row, path, self.reason)?;
        write_u32(&mut row, path, self.flags)?;
        Ok(row)
    }
}

fn write_u8<W: Write>(writer: &mut W, path: &Path, value: u8) -> Result<(), TraceGraphError> {
    writer
        .write_all(&[value])
        .map_err(|source| TraceGraphError::Io {
            path: path.to_path_buf(),
            source,
        })
}

fn write_u32<W: Write>(writer: &mut W, path: &Path, value: u32) -> Result<(), TraceGraphError> {
    writer
        .write_all(&value.to_le_bytes())
        .map_err(|source| TraceGraphError::Io {
            path: path.to_path_buf(),
            source,
        })
}

fn write_u64<W: Write>(writer: &mut W, path: &Path, value: u64) -> Result<(), TraceGraphError> {
    writer
        .write_all(&value.to_le_bytes())
        .map_err(|source| TraceGraphError::Io {
            path: path.to_path_buf(),
            source,
        })
}

fn write_str<W: Write>(writer: &mut W, path: &Path, value: &str) -> Result<(), TraceGraphError> {
    let len = u32::try_from(value.len()).map_err(|_| {
        TraceGraphError::InvalidArtifact(format!(
            "trace table string is too large: {}",
            path.display()
        ))
    })?;
    write_u32(writer, path, len)?;
    writer
        .write_all(value.as_bytes())
        .map_err(|source| TraceGraphError::Io {
            path: path.to_path_buf(),
            source,
        })
}

fn write_optional_str<W: Write>(
    writer: &mut W,
    path: &Path,
    value: Option<&str>,
) -> Result<(), TraceGraphError> {
    match value {
        Some(value) => {
            write_u8(writer, path, 1)?;
            write_str(writer, path, value)
        }
        None => write_u8(writer, path, 0),
    }
}

fn write_trace_binary_header<W: Write>(
    writer: &mut W,
    path: &Path,
    record_kind: u32,
    record_size: u32,
    record_count: u64,
    schema_hash: [u8; 32],
    payload_sha256: [u8; 32],
) -> Result<(), TraceGraphError> {
    let header = trace_binary_header_bytes(
        path,
        record_kind,
        record_size,
        record_count,
        schema_hash,
        payload_sha256,
    )?;
    writer
        .write_all(&header)
        .map_err(|source| TraceGraphError::Io {
            path: path.to_path_buf(),
            source,
        })
}

fn trace_binary_header_bytes(
    path: &Path,
    record_kind: u32,
    record_size: u32,
    record_count: u64,
    schema_hash: [u8; 32],
    payload_sha256: [u8; 32],
) -> Result<Vec<u8>, TraceGraphError> {
    let mut bytes = Vec::with_capacity(TRACE_BINARY_HEADER_LEN);
    bytes.extend_from_slice(TRACE_BINARY_MAGIC);
    write_u32(&mut bytes, path, TRACE_BINARY_FORMAT_VERSION)?;
    write_u32(&mut bytes, path, record_kind)?;
    write_u32(&mut bytes, path, record_size)?;
    write_u64(&mut bytes, path, record_count)?;
    write_u32(&mut bytes, path, TRACE_BINARY_ENDIAN_LITTLE)?;
    bytes.extend_from_slice(&schema_hash);
    bytes.extend_from_slice(&payload_sha256);
    Ok(bytes)
}

fn trace_binary_schema_hash(schema: &str) -> [u8; 32] {
    let digest = Sha256::digest(schema.as_bytes());
    let mut bytes = [0_u8; 32];
    bytes.copy_from_slice(&digest);
    bytes
}

fn trace_node_kind_code(kind: &str) -> u8 {
    match kind {
        "function" => 1,
        "cfg_block" => 2,
        "cfg_element" => 3,
        "occurrence" => 4,
        "callsite" => 5,
        "callee_boundary" => 6,
        _ => 255,
    }
}

fn trace_edge_kind_code(kind: &str) -> u8 {
    match kind {
        "function_contains_cfg_block" => 1,
        "cfg_block_contains_cfg_element" => 2,
        "cfg_element_contains_occurrence" => 3,
        "cfg_successor" => 4,
        "flow" => 5,
        "callsite_at_cfg_element" => 6,
        "call_argument" => 7,
        "call_resolves_to_function" => 8,
        "call_resolves_to_boundary" => 9,
        "def_use" => 10,
        _ => 255,
    }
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

struct TraceCompactWriter {
    outputs: TraceCompactOutputPaths,
    node_table: TraceNodeTableSink,
    edge_table: TraceEdgeTableSink,
    cfg_link_table: FixedTraceTableSink,
    callsite_table: FixedTraceTableSink,
    call_argument_table: FixedTraceTableSink,
    call_resolution_table: FixedTraceTableSink,
    occurrence_trace_index: JsonlSink,
    callsite_trace_index: Option<JsonlSink>,
    boundary_index: JsonlSink,
    cfg_link_index: Option<JsonlSink>,
    node_ordinals: HashMap<String, usize>,
    edge_ids: HashSet<String>,
    node_digests: Option<Vec<[u8; 32]>>,
    edge_digests: Option<Vec<[u8; 32]>>,
    cfg_link_digests: Option<Vec<[u8; 32]>>,
    anchor_ordinals: BTreeSet<usize>,
    edge_pairs: Vec<(usize, usize)>,
    graph_edge_missing_endpoint_count: usize,
    phase_timing_nanos: BTreeMap<String, u128>,
    total_started: Instant,
}

impl TraceCompactWriter {
    fn create(
        outputs: &TraceCompactOutputPaths,
        emit_audit_jsonl: bool,
        emit_keysets: bool,
    ) -> Result<Self, TraceGraphError> {
        fs::create_dir_all(&outputs.dir).map_err(|source| TraceGraphError::Io {
            path: outputs.dir.clone(),
            source,
        })?;
        for stale_path in [
            outputs.dir.join("node_table.jsonl"),
            outputs.dir.join("edge_table.jsonl"),
            outputs.callsite_trace_index.clone(),
            outputs.cfg_link_index.clone(),
            outputs.node_keyset_sha256.clone(),
            outputs.edge_keyset_sha256.clone(),
            outputs.cfg_link_keyset_sha256.clone(),
        ] {
            remove_file_if_exists(&stale_path)?;
        }
        Ok(Self {
            outputs: outputs.clone(),
            node_table: TraceNodeTableSink::create(&outputs.node_table_bin)?,
            edge_table: TraceEdgeTableSink::create(&outputs.edge_table_bin)?,
            cfg_link_table: FixedTraceTableSink::create(
                &outputs.cfg_link_table_bin,
                TRACE_CFG_LINK_RECORD_KIND,
                "cfg_link",
                TRACE_CFG_LINK_RECORD_SIZE,
                TRACE_CFG_LINK_TABLE_SCHEMA,
                vec![
                    "sealed_cfg_elements".to_string(),
                    "function_index".to_string(),
                    "cfg_index".to_string(),
                ],
            )?,
            callsite_table: FixedTraceTableSink::create(
                &outputs.callsite_table_bin,
                TRACE_CALLSITE_RECORD_KIND,
                "callsite",
                TRACE_CALLSITE_RECORD_SIZE,
                TRACE_CALLSITE_TABLE_SCHEMA,
                vec![
                    "sealed_call_facts".to_string(),
                    "function_index".to_string(),
                ],
            )?,
            call_argument_table: FixedTraceTableSink::create(
                &outputs.call_argument_table_bin,
                TRACE_CALL_ARGUMENT_RECORD_KIND,
                "call_argument",
                TRACE_CALL_ARGUMENT_RECORD_SIZE,
                TRACE_CALL_ARGUMENT_TABLE_SCHEMA,
                vec![
                    "sealed_call_facts".to_string(),
                    "occurrence_id_table".to_string(),
                ],
            )?,
            call_resolution_table: FixedTraceTableSink::create(
                &outputs.call_resolution_table_bin,
                TRACE_CALL_RESOLUTION_RECORD_KIND,
                "call_resolution",
                TRACE_CALL_RESOLUTION_RECORD_SIZE,
                TRACE_CALL_RESOLUTION_TABLE_SCHEMA,
                vec![
                    "sealed_call_facts".to_string(),
                    "function_index".to_string(),
                ],
            )?,
            occurrence_trace_index: JsonlSink::create(&outputs.occurrence_trace_index)?,
            callsite_trace_index: if emit_audit_jsonl {
                Some(JsonlSink::create(&outputs.callsite_trace_index)?)
            } else {
                None
            },
            boundary_index: JsonlSink::create(&outputs.boundary_index)?,
            cfg_link_index: if emit_audit_jsonl {
                Some(JsonlSink::create(&outputs.cfg_link_index)?)
            } else {
                None
            },
            node_ordinals: HashMap::new(),
            edge_ids: HashSet::new(),
            node_digests: emit_keysets.then(Vec::new),
            edge_digests: emit_keysets.then(Vec::new),
            cfg_link_digests: emit_keysets.then(Vec::new),
            anchor_ordinals: BTreeSet::new(),
            edge_pairs: Vec::new(),
            graph_edge_missing_endpoint_count: 0,
            phase_timing_nanos: BTreeMap::new(),
            total_started: Instant::now(),
        })
    }

    fn emit_node(&mut self, node_id: String, kind: &str, primary_id: Option<String>) -> usize {
        if let Some(ordinal) = self.node_ordinals.get(&node_id).copied() {
            return ordinal;
        }
        let ordinal = self.node_ordinals.len();
        self.node_ordinals.insert(node_id.clone(), ordinal);
        if matches!(kind, "function" | "cfg_block" | "cfg_element") {
            self.anchor_ordinals.insert(ordinal);
        }
        if let Some(node_digests) = self.node_digests.as_mut() {
            node_digests.push(sha256_digest_bytes(&node_id));
        }
        let started = Instant::now();
        self.node_table.push(TraceNodeTableRecord {
            ordinal,
            kind,
            node_id: &node_id,
            primary_id: primary_id.as_deref(),
        });
        self.add_elapsed("write_node_table_ms", started);
        ordinal
    }

    fn emit_edge(
        &mut self,
        edge_id: String,
        kind: &str,
        from_node_id: &str,
        to_node_id: &str,
        payload_ref: Option<String>,
    ) -> Option<TraceCompactEdgeRef> {
        let edge_ordinal = self.edge_ids.len();
        if !self.edge_ids.insert(edge_id.clone()) {
            return None;
        }
        let Some(from_ordinal) = self.node_ordinals.get(from_node_id).copied() else {
            self.graph_edge_missing_endpoint_count += 1;
            return None;
        };
        let Some(to_ordinal) = self.node_ordinals.get(to_node_id).copied() else {
            self.graph_edge_missing_endpoint_count += 1;
            return None;
        };
        if let Some(edge_digests) = self.edge_digests.as_mut() {
            edge_digests.push(sha256_digest_bytes(&edge_id));
        }
        self.edge_pairs.push((from_ordinal, to_ordinal));
        let started = Instant::now();
        self.edge_table.push(TraceEdgeTableRecord {
            edge_ordinal,
            from_ordinal,
            to_ordinal,
            kind,
            payload_ref: payload_ref.as_deref(),
        });
        self.add_elapsed("write_edge_table_ms", started);
        Some(TraceCompactEdgeRef {
            edge_ordinal,
            from_ordinal,
            to_ordinal,
        })
    }

    fn node_ordinal(&self, node_id: &str) -> Option<usize> {
        self.node_ordinals.get(node_id).copied()
    }

    fn call_argument_count(&self) -> usize {
        self.call_argument_table.count
    }

    fn call_resolution_count(&self) -> usize {
        self.call_resolution_table.count
    }

    fn push_occurrence_trace(&mut self, value: Value) {
        let started = Instant::now();
        self.occurrence_trace_index.push(value);
        self.add_elapsed("write_occurrence_trace_index_ms", started);
    }

    fn push_callsite_record(&mut self, record: CallsiteRecord) {
        let started = Instant::now();
        match record.encode(&self.outputs.callsite_table_bin) {
            Ok(row) => self.callsite_table.push_row(row),
            Err(error) => self.callsite_table.error = Some(error),
        }
        self.add_elapsed("write_callsite_table_ms", started);
    }

    fn push_call_argument_record(&mut self, record: CallArgumentRecord) {
        let started = Instant::now();
        match record.encode(&self.outputs.call_argument_table_bin) {
            Ok(row) => self.call_argument_table.push_row(row),
            Err(error) => self.call_argument_table.error = Some(error),
        }
        self.add_elapsed("write_call_argument_table_ms", started);
    }

    fn push_call_resolution_record(&mut self, record: CallResolutionRecord) {
        let started = Instant::now();
        match record.encode(&self.outputs.call_resolution_table_bin) {
            Ok(row) => self.call_resolution_table.push_row(row),
            Err(error) => self.call_resolution_table.error = Some(error),
        }
        self.add_elapsed("write_call_resolution_table_ms", started);
    }

    fn push_callsite_trace_audit(&mut self, value: Value) {
        let started = Instant::now();
        if let Some(callsite_trace_index) = self.callsite_trace_index.as_mut() {
            callsite_trace_index.push(value);
        }
        self.add_elapsed("write_callsite_trace_index_ms", started);
    }

    fn push_boundary(&mut self, value: Value) {
        let started = Instant::now();
        self.boundary_index.push(value);
        self.add_elapsed("write_boundary_index_ms", started);
    }

    fn push_cfg_link_record(&mut self, cfg_element_key: &str, record: CfgLinkRecord) {
        let started = Instant::now();
        if let Some(cfg_link_digests) = self.cfg_link_digests.as_mut() {
            cfg_link_digests.push(sha256_digest_bytes(cfg_element_key));
        }
        match record.encode(&self.outputs.cfg_link_table_bin) {
            Ok(row) => self.cfg_link_table.push_row(row),
            Err(error) => self.cfg_link_table.error = Some(error),
        }
        self.add_elapsed("write_cfg_link_table_ms", started);
    }

    fn push_cfg_link_audit(&mut self, value: Value) {
        let started = Instant::now();
        if let Some(cfg_link_index) = self.cfg_link_index.as_mut() {
            cfg_link_index.push(value);
        }
        self.add_elapsed("write_cfg_link_index_ms", started);
    }

    fn add_elapsed(&mut self, key: &str, started: Instant) {
        *self.phase_timing_nanos.entry(key.to_string()).or_insert(0) +=
            started.elapsed().as_nanos();
    }

    fn finish(
        self,
        input: TraceCompactManifestInput,
    ) -> Result<TraceCompactFinish, TraceGraphError> {
        let TraceCompactWriter {
            outputs,
            node_table,
            edge_table,
            cfg_link_table,
            callsite_table,
            call_argument_table,
            call_resolution_table,
            occurrence_trace_index,
            callsite_trace_index,
            boundary_index,
            cfg_link_index,
            node_ordinals,
            node_digests,
            edge_digests,
            cfg_link_digests,
            anchor_ordinals,
            edge_pairs,
            graph_edge_missing_endpoint_count,
            mut phase_timing_nanos,
            total_started,
            ..
        } = self;
        let keysets_emitted = node_digests.is_some();
        let component_summary = trace_component_summary_from_parts(
            node_ordinals.len(),
            &anchor_ordinals,
            &edge_pairs,
            graph_edge_missing_endpoint_count,
        );
        let mut artifacts = BTreeMap::new();
        let mut binary_tables = BTreeMap::new();
        let started = Instant::now();
        let node_table_stats = node_table.finish()?;
        let node_count = node_table_stats.table.record_count;
        insert_binary_artifact(
            "node_table_bin",
            node_table_stats,
            &mut artifacts,
            &mut binary_tables,
        );
        add_elapsed_to(&mut phase_timing_nanos, "write_node_table_ms", started);
        let started = Instant::now();
        let edge_table_stats = edge_table.finish()?;
        let edge_count = edge_table_stats.table.record_count;
        insert_binary_artifact(
            "edge_table_bin",
            edge_table_stats,
            &mut artifacts,
            &mut binary_tables,
        );
        add_elapsed_to(&mut phase_timing_nanos, "write_edge_table_ms", started);
        let started = Instant::now();
        insert_artifact(
            "occurrence_trace_index",
            occurrence_trace_index.finish()?,
            &mut artifacts,
        );
        add_elapsed_to(
            &mut phase_timing_nanos,
            "write_occurrence_trace_index_ms",
            started,
        );
        let started = Instant::now();
        let cfg_link_table_stats = cfg_link_table.finish()?;
        let cfg_link_count = cfg_link_table_stats.table.record_count;
        insert_binary_artifact(
            "cfg_link_table_bin",
            cfg_link_table_stats,
            &mut artifacts,
            &mut binary_tables,
        );
        add_elapsed_to(&mut phase_timing_nanos, "write_cfg_link_table_ms", started);
        let started = Instant::now();
        let callsite_table_stats = callsite_table.finish()?;
        let callsite_table_count = callsite_table_stats.table.record_count;
        insert_binary_artifact(
            "callsite_table_bin",
            callsite_table_stats,
            &mut artifacts,
            &mut binary_tables,
        );
        add_elapsed_to(&mut phase_timing_nanos, "write_callsite_table_ms", started);
        let started = Instant::now();
        insert_binary_artifact(
            "call_argument_table_bin",
            call_argument_table.finish()?,
            &mut artifacts,
            &mut binary_tables,
        );
        add_elapsed_to(
            &mut phase_timing_nanos,
            "write_call_argument_table_ms",
            started,
        );
        let started = Instant::now();
        insert_binary_artifact(
            "call_resolution_table_bin",
            call_resolution_table.finish()?,
            &mut artifacts,
            &mut binary_tables,
        );
        add_elapsed_to(
            &mut phase_timing_nanos,
            "write_call_resolution_table_ms",
            started,
        );
        let started = Instant::now();
        if let Some(callsite_trace_index) = callsite_trace_index {
            insert_artifact(
                "callsite_trace_index",
                callsite_trace_index.finish()?,
                &mut artifacts,
            );
        }
        add_elapsed_to(
            &mut phase_timing_nanos,
            "write_callsite_trace_index_ms",
            started,
        );
        let started = Instant::now();
        insert_artifact("boundary_index", boundary_index.finish()?, &mut artifacts);
        add_elapsed_to(&mut phase_timing_nanos, "write_boundary_index_ms", started);
        let started = Instant::now();
        if let Some(cfg_link_index) = cfg_link_index {
            insert_artifact("cfg_link_index", cfg_link_index.finish()?, &mut artifacts);
        }
        add_elapsed_to(&mut phase_timing_nanos, "write_cfg_link_index_ms", started);
        if let Some(node_digests) = node_digests {
            let started = Instant::now();
            let mut node_keyset_stats = write_digest_keyset(
                &outputs.node_keyset_sha256,
                TRACE_NODE_KEYSET_RECORD_KIND,
                "node_keyset_sha256",
                TRACE_NODE_KEYSET_SCHEMA,
                node_digests,
            )?;
            node_keyset_stats.table.derived_from = vec![
                "function_index".to_string(),
                "cfg_index".to_string(),
                "sealed_cfg_elements".to_string(),
                "occurrence_trace_rows".to_string(),
                "sealed_call_facts".to_string(),
            ];
            insert_binary_artifact(
                "node_keyset_sha256",
                node_keyset_stats,
                &mut artifacts,
                &mut binary_tables,
            );
            add_elapsed_to(&mut phase_timing_nanos, "write_node_keyset_ms", started);
        }
        if let Some(edge_digests) = edge_digests {
            let started = Instant::now();
            let mut edge_keyset_stats = write_digest_keyset(
                &outputs.edge_keyset_sha256,
                TRACE_EDGE_KEYSET_RECORD_KIND,
                "edge_keyset_sha256",
                TRACE_EDGE_KEYSET_SCHEMA,
                edge_digests,
            )?;
            edge_keyset_stats.table.derived_from = vec![
                "function_index".to_string(),
                "cfg_index".to_string(),
                "sealed_cfg_edges".to_string(),
                "sealed_flow_edges".to_string(),
                "sealed_call_facts".to_string(),
                "occurrence_id_table".to_string(),
            ];
            insert_binary_artifact(
                "edge_keyset_sha256",
                edge_keyset_stats,
                &mut artifacts,
                &mut binary_tables,
            );
            add_elapsed_to(&mut phase_timing_nanos, "write_edge_keyset_ms", started);
        }
        if let Some(cfg_link_digests) = cfg_link_digests {
            let started = Instant::now();
            let mut cfg_link_keyset_stats = write_digest_keyset(
                &outputs.cfg_link_keyset_sha256,
                TRACE_CFG_LINK_KEYSET_RECORD_KIND,
                "cfg_link_keyset_sha256",
                TRACE_CFG_LINK_KEYSET_SCHEMA,
                cfg_link_digests,
            )?;
            cfg_link_keyset_stats.table.derived_from = vec![
                "sealed_cfg_elements".to_string(),
                "cfg_link_table_bin".to_string(),
            ];
            insert_binary_artifact(
                "cfg_link_keyset_sha256",
                cfg_link_keyset_stats,
                &mut artifacts,
                &mut binary_tables,
            );
            add_elapsed_to(&mut phase_timing_nanos, "write_cfg_link_keyset_ms", started);
        }
        if cfg_link_count != input.cfg_element_count {
            return Err(TraceGraphError::InvalidArtifact(format!(
                "cfg link table row count {} does not match cfg_element_count {}",
                cfg_link_count, input.cfg_element_count
            )));
        }
        if callsite_table_count != input.callsite_count {
            return Err(TraceGraphError::InvalidArtifact(format!(
                "callsite table row count {} does not match callsite_count {}",
                callsite_table_count, input.callsite_count
            )));
        }
        let mut phase_timings = finalize_phase_timing_ms(phase_timing_nanos);
        phase_timings
            .entry("write_compact_artifact_stats_ms".to_string())
            .or_insert(0);
        phase_timings
            .entry("write_compact_binary_manifest_ms".to_string())
            .or_insert(0);
        phase_timings
            .entry("write_node_keyset_ms".to_string())
            .or_insert(0);
        phase_timings
            .entry("write_edge_keyset_ms".to_string())
            .or_insert(0);
        phase_timings
            .entry("write_cfg_link_keyset_ms".to_string())
            .or_insert(0);
        phase_timings.insert(
            "write_compact_total_ms".to_string(),
            total_started.elapsed().as_millis() as u64,
        );
        let manifest = TraceCompactManifest {
            schema_version: TRACE_GRAPH_SCHEMA_VERSION,
            generator_version: "trace_graph_compact_v1".to_string(),
            output_mode: "compact".to_string(),
            node_count,
            edge_count,
            function_count: input.function_count,
            cfg_block_count: input.cfg_block_count,
            cfg_element_count: input.cfg_element_count,
            occurrence_count: input.occurrence_count,
            callsite_count: input.callsite_count,
            callee_boundary_count: input.callee_boundary_count,
            artifacts: artifacts.clone(),
            binary_tables: binary_tables.clone(),
            phase_timings: phase_timings.clone(),
            full_trace_jsonl_emitted: false,
            keysets_emitted,
        };
        let manifest_stats = write_json_pretty_with_stats(&outputs.manifest, &manifest)?;
        insert_artifact("trace_compact_manifest", manifest_stats, &mut artifacts);
        Ok(TraceCompactFinish {
            node_count,
            edge_count,
            component_summary,
            phase_timings,
            artifacts,
        })
    }
}

#[derive(Debug, Clone, Copy)]
#[allow(dead_code)]
struct TraceCompactEdgeRef {
    edge_ordinal: usize,
    from_ordinal: usize,
    to_ordinal: usize,
}

struct TraceCompactManifestInput {
    function_count: usize,
    cfg_block_count: usize,
    cfg_element_count: usize,
    occurrence_count: usize,
    callsite_count: usize,
    callee_boundary_count: usize,
}

struct TraceCompactFinish {
    node_count: usize,
    edge_count: usize,
    component_summary: TraceComponentSummary,
    phase_timings: BTreeMap<String, u64>,
    artifacts: BTreeMap<String, TraceGraphArtifactInfo>,
}

fn insert_artifact(
    key: &str,
    artifact: TraceGraphArtifactInfo,
    artifacts: &mut BTreeMap<String, TraceGraphArtifactInfo>,
) {
    artifacts.insert(key.to_string(), artifact);
}

fn insert_binary_artifact(
    key: &str,
    stats: TraceBinaryArtifactStats,
    artifacts: &mut BTreeMap<String, TraceGraphArtifactInfo>,
    binary_tables: &mut BTreeMap<String, TraceBinaryTableInfo>,
) {
    artifacts.insert(key.to_string(), stats.artifact);
    binary_tables.insert(key.to_string(), stats.table);
}

fn add_elapsed_to(timings: &mut BTreeMap<String, u128>, key: &str, started: Instant) {
    *timings.entry(key.to_string()).or_insert(0) += started.elapsed().as_nanos();
}

fn finalize_phase_timing_ms(timings: BTreeMap<String, u128>) -> BTreeMap<String, u64> {
    timings
        .into_iter()
        .map(|(key, nanos)| (key, ((nanos + 999_999) / 1_000_000) as u64))
        .collect()
}

fn write_digest_keyset(
    path: &Path,
    record_kind: u32,
    record_kind_name: &'static str,
    schema: &str,
    mut digests: Vec<[u8; 32]>,
) -> Result<TraceBinaryArtifactStats, TraceGraphError> {
    digests.sort_unstable();
    digests.dedup();
    let mut payload = Vec::with_capacity(digests.len() * 32);
    for digest in digests {
        payload.extend_from_slice(&digest);
    }
    let payload_sha256 = Sha256::digest(&payload);
    let mut payload_hash = [0_u8; 32];
    payload_hash.copy_from_slice(&payload_sha256);
    let schema_hash = trace_binary_schema_hash(schema);
    let final_header = trace_binary_header_bytes(
        path,
        record_kind,
        32,
        (payload.len() / 32) as u64,
        schema_hash,
        payload_hash,
    )?;
    let mut file = trace_compact_writer(path)?;
    file.write_all(&final_header)
        .map_err(|source| TraceGraphError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    file.write_all(&payload)
        .map_err(|source| TraceGraphError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    file.flush().map_err(|source| TraceGraphError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let payload_sha256 = hex_bytes(&payload_hash);
    Ok(TraceBinaryArtifactStats {
        artifact: TraceGraphArtifactInfo {
            path: path.to_path_buf(),
            sha256: payload_sha256.clone(),
            sha256_kind: "payload_sha256".to_string(),
            bytes: TRACE_BINARY_HEADER_LEN as u64 + payload.len() as u64,
            row_count: Some(payload.len() / 32),
        },
        table: TraceBinaryTableInfo {
            path: path.to_path_buf(),
            format_version: TRACE_BINARY_FORMAT_VERSION,
            record_kind,
            record_kind_name: record_kind_name.to_string(),
            record_size: 32,
            record_count: payload.len() / 32,
            endianness: "little".to_string(),
            endianness_code: TRACE_BINARY_ENDIAN_LITTLE,
            schema_hash: hex_bytes(&schema_hash),
            header_sha256: format!("{:x}", Sha256::digest(&final_header)),
            payload_sha256,
            derived_from: Vec::new(),
        },
    })
}

fn sha256_digest_bytes(value: &str) -> [u8; 32] {
    let digest = Sha256::digest(value.as_bytes());
    let mut bytes = [0_u8; 32];
    bytes.copy_from_slice(&digest);
    bytes
}

fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TraceGraphOutput {
    pub manifest: TraceGraphManifest,
    pub outputs: TraceGraphOutputPaths,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TraceGraphOutputPaths {
    pub manifest: PathBuf,
    pub compact: TraceCompactOutputPaths,
    pub integrity: PathBuf,
    pub diagnostics: PathBuf,
}

impl TraceGraphOutputPaths {
    pub fn under(out_dir: &Path) -> Self {
        Self {
            manifest: out_dir.join("trace_graph_manifest.json"),
            compact: TraceCompactOutputPaths::under(&out_dir.join("trace_compact")),
            integrity: out_dir.join("trace_integrity.json"),
            diagnostics: out_dir.join("diagnostics.jsonl"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TraceCompactOutputPaths {
    pub dir: PathBuf,
    pub manifest: PathBuf,
    pub node_keyset_sha256: PathBuf,
    pub edge_keyset_sha256: PathBuf,
    pub cfg_link_keyset_sha256: PathBuf,
    pub node_table_bin: PathBuf,
    pub edge_table_bin: PathBuf,
    pub cfg_link_table_bin: PathBuf,
    pub callsite_table_bin: PathBuf,
    pub call_argument_table_bin: PathBuf,
    pub call_resolution_table_bin: PathBuf,
    pub occurrence_trace_index: PathBuf,
    pub callsite_trace_index: PathBuf,
    pub boundary_index: PathBuf,
    pub cfg_link_index: PathBuf,
}

impl TraceCompactOutputPaths {
    pub fn under(dir: &Path) -> Self {
        Self {
            dir: dir.to_path_buf(),
            manifest: dir.join("trace_compact_manifest.json"),
            node_keyset_sha256: dir.join("node_keyset.sha256.bin"),
            edge_keyset_sha256: dir.join("edge_keyset.sha256.bin"),
            cfg_link_keyset_sha256: dir.join("cfg_link_keyset.sha256.bin"),
            node_table_bin: dir.join("node_table.bin"),
            edge_table_bin: dir.join("edge_table.bin"),
            cfg_link_table_bin: dir.join("cfg_link_table.bin"),
            callsite_table_bin: dir.join("callsite_table.bin"),
            call_argument_table_bin: dir.join("call_argument_table.bin"),
            call_resolution_table_bin: dir.join("call_resolution_table.bin"),
            occurrence_trace_index: dir.join("occurrence_trace_index.jsonl"),
            callsite_trace_index: dir.join("callsite_trace_index.jsonl"),
            boundary_index: dir.join("boundary_index.jsonl"),
            cfg_link_index: dir.join("cfg_link_index.jsonl"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TraceGraphManifest {
    pub schema_version: u32,
    pub graph_type: String,
    pub output_mode: String,
    pub status: TraceGraphStatus,
    pub failure_reason: Option<String>,
    pub input_program_graph_manifest: PathBuf,
    pub input_program_graph_manifest_sha256: String,
    pub outputs: TraceGraphOutputPaths,
    pub trace_compact_manifest: Option<PathBuf>,
    pub full_trace_jsonl_emitted: bool,
    #[serde(default)]
    pub trace_keysets_emitted: bool,
    pub node_count: usize,
    pub edge_count: usize,
    pub function_count: usize,
    pub cfg_block_count: usize,
    pub cfg_element_count: usize,
    pub occurrence_count: usize,
    pub callsite_count: usize,
    pub callee_boundary_count: usize,
    pub callee_boundary_by_reason: BTreeMap<String, usize>,
    pub blocking_defect_count: usize,
    pub unanchored_component_count: usize,
    pub diagnostics_count: usize,
    pub integrity: TraceGraphIntegritySummary,
    pub used_artifacts: BTreeMap<String, TraceGraphArtifactInfo>,
    pub phase_timings: Vec<TraceGraphPhaseTiming>,
    pub artifact_bytes: BTreeMap<String, u64>,
    pub artifact_sha256: BTreeMap<String, String>,
    pub row_counts: BTreeMap<String, usize>,
    pub compact_artifact_bytes: BTreeMap<String, u64>,
    pub compact_artifact_sha256: BTreeMap<String, String>,
    pub compact_row_counts: BTreeMap<String, usize>,
    pub compact_phase_timings: BTreeMap<String, u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TraceCompactManifest {
    pub schema_version: u32,
    pub generator_version: String,
    pub output_mode: String,
    pub node_count: usize,
    pub edge_count: usize,
    pub function_count: usize,
    pub cfg_block_count: usize,
    pub cfg_element_count: usize,
    pub occurrence_count: usize,
    pub callsite_count: usize,
    pub callee_boundary_count: usize,
    pub artifacts: BTreeMap<String, TraceGraphArtifactInfo>,
    pub binary_tables: BTreeMap<String, TraceBinaryTableInfo>,
    pub phase_timings: BTreeMap<String, u64>,
    pub full_trace_jsonl_emitted: bool,
    #[serde(default)]
    pub keysets_emitted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TraceBinaryTableInfo {
    pub path: PathBuf,
    pub format_version: u32,
    pub record_kind: u32,
    pub record_kind_name: String,
    pub record_size: u32,
    pub record_count: usize,
    pub endianness: String,
    pub endianness_code: u32,
    pub schema_hash: String,
    pub header_sha256: String,
    pub payload_sha256: String,
    pub derived_from: Vec<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TraceGraphStatus {
    Succeeded,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TraceGraphIntegritySummary {
    pub node_count: usize,
    pub edge_count: usize,
    pub callsite_count: usize,
    pub callee_boundary_count: usize,
    pub callee_boundary_by_reason: BTreeMap<String, usize>,
    pub disconnected_component_count: usize,
    pub unanchored_component_count: usize,
    pub graph_edge_missing_endpoint_count: usize,
    pub blocking_defect_count: usize,
}

#[derive(Debug, Serialize)]
struct TraceGraphIntegrityReport {
    schema_version: u32,
    report_type: String,
    status: TraceGraphStatus,
    summary: TraceGraphIntegritySummary,
}

impl Default for TraceGraphIntegritySummary {
    fn default() -> Self {
        Self {
            node_count: 0,
            edge_count: 0,
            callsite_count: 0,
            callee_boundary_count: 0,
            callee_boundary_by_reason: BTreeMap::new(),
            disconnected_component_count: 0,
            unanchored_component_count: 0,
            graph_edge_missing_endpoint_count: 0,
            blocking_defect_count: 0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TraceGraphArtifactInfo {
    pub path: PathBuf,
    pub sha256: String,
    #[serde(default = "default_sha256_kind")]
    pub sha256_kind: String,
    pub bytes: u64,
    pub row_count: Option<usize>,
}

fn default_sha256_kind() -> String {
    "file_sha256".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TraceGraphPhaseTiming {
    pub phase: String,
    pub duration_ms: u64,
}

impl TraceGraphPhaseTiming {
    fn from_elapsed(phase: impl Into<String>, started: Instant) -> Self {
        Self {
            phase: phase.into(),
            duration_ms: started.elapsed().as_millis() as u64,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TraceGraphDiagnostic {
    pub severity: String,
    pub kind: String,
    pub message: String,
}

impl TraceGraphDiagnostic {
    fn error(kind: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            severity: "error".to_string(),
            kind: kind.into(),
            message: message.into(),
        }
    }
}

#[derive(Debug)]
pub enum TraceGraphError {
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
        diagnostics: Vec<TraceGraphDiagnostic>,
    },
}

impl TraceGraphError {
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Gate { .. } => 42,
            Self::Io { .. } | Self::Json { .. } | Self::JsonValue(_) | Self::InvalidArtifact(_) => {
                40
            }
        }
    }
}

impl fmt::Display for TraceGraphError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, source } => {
                write!(f, "trace graph I/O error at {}: {}", path.display(), source)
            }
            Self::Json { path, source } => {
                write!(
                    f,
                    "trace graph JSON error at {}: {}",
                    path.display(),
                    source
                )
            }
            Self::JsonValue(source) => write!(f, "trace graph JSON error: {source}"),
            Self::InvalidArtifact(message) => write!(f, "trace graph invalid artifact: {message}"),
            Self::Gate { diagnostics } => write!(
                f,
                "trace graph gate rejected program graph package with {} diagnostics",
                diagnostics.len()
            ),
        }
    }
}

impl Error for TraceGraphError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Json { source, .. } => Some(source),
            Self::JsonValue(source) => Some(source),
            Self::InvalidArtifact(_) | Self::Gate { .. } => None,
        }
    }
}

#[derive(Debug, Clone)]
struct ProgramGraphTraceArtifacts {
    function_index: PathBuf,
    cfg_index: PathBuf,
    occurrence_id_table: PathBuf,
    occurrence_trace_rows: PathBuf,
}

#[derive(Debug, Clone)]
struct VerifiedTraceArtifacts {
    cfg_edges: ArtifactPath,
    cfg_elements: ArtifactPath,
    call_facts: ArtifactPath,
    flow_edges: ArtifactPath,
}

#[derive(Debug, Clone)]
struct ArtifactPath {
    path: PathBuf,
    sha256: String,
}

#[derive(Debug)]
struct TraceFactTables {
    functions: BTreeMap<String, FunctionIndexRow>,
    function_by_usr: HashMap<String, String>,
    cfg_blocks: BTreeMap<String, CfgIndexRow>,
    occurrence_ordinals: HashMap<String, usize>,
    occurrence_trace_rows: PathBuf,
    function_count: usize,
    cfg_block_count: usize,
}

#[derive(Debug, Default)]
struct TraceBuildSummary {
    node_count: usize,
    edge_count: usize,
    function_count: usize,
    cfg_block_count: usize,
    cfg_element_count: usize,
    occurrence_count: usize,
    callsite_count: usize,
    callee_boundary_count: usize,
    callee_boundary_by_reason: BTreeMap<String, usize>,
    component_summary: TraceComponentSummary,
    compact_phase_timings: BTreeMap<String, u64>,
    artifacts: BTreeMap<String, TraceGraphArtifactInfo>,
}

#[derive(Debug, Clone, Default)]
struct TraceComponentSummary {
    disconnected_component_count: usize,
    unanchored_component_count: usize,
    graph_edge_missing_endpoint_count: usize,
}

#[derive(Debug, Clone)]
struct BoundaryNode {
    node_id: String,
    reason: String,
    callee_usr: Option<String>,
    callee_name: Option<String>,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct FunctionIndexRow {
    function_id: Option<String>,
    usr: Option<String>,
    qualified_name: Option<String>,
    display_name: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CfgIndexRow {
    kind: Option<String>,
    block_id: Option<String>,
    function_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct CfgElementRow {
    element_id: Option<String>,
    function_id: Option<String>,
    block_id: Option<String>,
    tu_id: Option<u64>,
    statement_kind: Option<String>,
    path: Option<String>,
    relative_path: Option<String>,
    range: Option<Value>,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct CfgEdgeRow {
    edge_id: Option<String>,
    function_id: Option<String>,
    tu_id: Option<u64>,
    from_block_id: Option<String>,
    to_block_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct OccurrenceTraceRow {
    ordinal: usize,
    tu_id: Option<u64>,
    function_id: Option<String>,
    cfg_block_id: Option<String>,
    cfg_element_id: Option<String>,
    role: Option<String>,
    access_path: Option<String>,
    file_id: Option<String>,
    line: Option<u64>,
    column: Option<u64>,
    confidence: Option<String>,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct FlowEdgeRow {
    edge_id: Option<String>,
    tu_id: Option<u64>,
    kind: Option<String>,
    from_occurrence_id: Option<String>,
    to_occurrence_id: Option<String>,
    evidence_path: Option<String>,
    evidence_range: Option<Value>,
    confidence: Option<String>,
    cfg_block_id: Option<String>,
    cfg_element_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CallFactRow {
    call_id: Option<String>,
    tu_id: Option<u64>,
    callee_usr: Option<String>,
    callee_name: Option<String>,
    enclosing_function_id: Option<String>,
    #[serde(default)]
    argument_occurrence_ids: Vec<String>,
    path: Option<String>,
    relative_path: Option<String>,
    range: Option<Value>,
    confidence: Option<String>,
    cfg_block_id: Option<String>,
    cfg_element_id: Option<String>,
}

struct TraceOutputStats {
    bytes: BTreeMap<String, u64>,
    rows: BTreeMap<String, usize>,
    sha256: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
struct TraceBinaryArtifactStats {
    artifact: TraceGraphArtifactInfo,
    table: TraceBinaryTableInfo,
}

struct FileStats {
    bytes: u64,
    rows: usize,
    sha256: String,
}

struct UnionFind {
    parent: Vec<usize>,
    rank: Vec<u8>,
}

impl UnionFind {
    fn new(len: usize) -> Self {
        Self {
            parent: (0..len).collect(),
            rank: vec![0; len],
        }
    }

    fn find(&mut self, value: usize) -> usize {
        if self.parent[value] != value {
            self.parent[value] = self.find(self.parent[value]);
        }
        self.parent[value]
    }

    fn union(&mut self, left: usize, right: usize) {
        let left_root = self.find(left);
        let right_root = self.find(right);
        if left_root == right_root {
            return;
        }
        match self.rank[left_root].cmp(&self.rank[right_root]) {
            std::cmp::Ordering::Less => self.parent[left_root] = right_root,
            std::cmp::Ordering::Greater => self.parent[right_root] = left_root,
            std::cmp::Ordering::Equal => {
                self.parent[right_root] = left_root;
                self.rank[left_root] += 1;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::program_graph::{
        OccurrenceCompactCacheStatus, ProgramGraphDerivedIndex, ProgramGraphIntegritySummary,
        ProgramGraphManifest, ProgramGraphOutputPaths, ProgramGraphQuality, ProgramGraphStatus,
        PROGRAM_GRAPH_SCHEMA_VERSION,
    };
    use crate::reverse_compile::ReverseCompileRunner;
    use crate::verified_flow::{
        VerifiedFlowOutputPaths, VerifiedPipelineStatus, VERIFIED_FLOW_SCHEMA_VERSION,
    };
    use serde_json::json;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn def_use_edge_kind_code_is_stable() {
        assert_eq!(trace_edge_kind_code("def_use"), 10);
    }

    #[test]
    fn trace_graph_builds_anchored_graph_and_boundaries_without_symbol_occurrences() {
        let fixture = trace_fixture("trace-graph-ok", TraceFixtureEdit::None);
        fs::remove_file(fixture.root.join("flow/symbol_occurrences.jsonl")).unwrap();

        let output = build_trace_graph(&TraceGraphRequest {
            program_graph_manifest: fixture.program_graph_manifest,
            out_dir: fixture.root.join("trace"),
            emit_audit_jsonl: false,
            emit_keysets: false,
        })
        .unwrap();

        assert_eq!(output.manifest.status, TraceGraphStatus::Succeeded);
        assert_eq!(output.manifest.blocking_defect_count, 0);
        assert_eq!(output.manifest.unanchored_component_count, 0);
        assert_eq!(output.manifest.function_count, 2);
        assert_eq!(output.manifest.cfg_block_count, 1);
        assert_eq!(output.manifest.cfg_element_count, 1);
        assert_eq!(output.manifest.occurrence_count, 2);
        assert_eq!(output.manifest.callsite_count, 3);
        assert_eq!(output.manifest.callee_boundary_count, 2);
        assert_eq!(
            output
                .manifest
                .callee_boundary_by_reason
                .get("external_or_unindexed"),
            Some(&1)
        );
        assert_eq!(
            output
                .manifest
                .callee_boundary_by_reason
                .get("missing_callee_usr"),
            Some(&1)
        );
        assert_eq!(output.manifest.output_mode, "compact");
        assert!(!output.manifest.full_trace_jsonl_emitted);
        assert!(!output.manifest.trace_keysets_emitted);
        assert_eq!(
            output.manifest.trace_compact_manifest,
            Some(output.outputs.compact.manifest.clone())
        );
        assert!(!output
            .outputs
            .manifest
            .with_file_name("trace_nodes.jsonl")
            .exists());
        assert!(!output
            .outputs
            .manifest
            .with_file_name("trace_edges.jsonl")
            .exists());
        assert!(!output
            .outputs
            .manifest
            .with_file_name("trace_index.jsonl")
            .exists());
        assert!(!output.outputs.compact.node_keyset_sha256.exists());
        assert!(!output.outputs.compact.edge_keyset_sha256.exists());
        assert!(!output.outputs.compact.cfg_link_keyset_sha256.exists());

        let node_table_bytes = fs::read(&output.outputs.compact.node_table_bin).unwrap();
        let node_table_text = String::from_utf8_lossy(&node_table_bytes);
        let edge_rows = read_trace_edge_table(&output.outputs.compact.edge_table_bin).unwrap();
        let edge_kinds = edge_rows
            .iter()
            .map(|edge| edge.kind)
            .collect::<BTreeSet<_>>();
        let occurrence_trace =
            fs::read_to_string(&output.outputs.compact.occurrence_trace_index).unwrap();
        let boundary_index = fs::read_to_string(&output.outputs.compact.boundary_index).unwrap();
        let cfg_links = read_cfg_link_table(&output.outputs.compact.cfg_link_table_bin).unwrap();
        let callsites = read_callsite_table(&output.outputs.compact.callsite_table_bin).unwrap();
        let call_arguments =
            read_call_argument_table(&output.outputs.compact.call_argument_table_bin).unwrap();
        let call_resolutions =
            read_call_resolution_table(&output.outputs.compact.call_resolution_table_bin).unwrap();

        assert!(!output.outputs.compact.callsite_trace_index.exists());
        assert!(!output.outputs.compact.cfg_link_index.exists());

        assert_eq!(
            read_binary_table_count(
                &output.outputs.compact.node_table_bin,
                TRACE_NODE_RECORD_KIND,
                trace_binary_schema_hash(TRACE_NODE_TABLE_SCHEMA),
            )
            .unwrap(),
            output.manifest.node_count
        );
        assert_eq!(
            read_binary_table_count(
                &output.outputs.compact.edge_table_bin,
                TRACE_EDGE_RECORD_KIND,
                trace_binary_schema_hash(TRACE_EDGE_TABLE_SCHEMA),
            )
            .unwrap(),
            output.manifest.edge_count
        );
        assert!(output
            .manifest
            .compact_phase_timings
            .contains_key("write_node_table_ms"));
        assert!(output
            .manifest
            .compact_phase_timings
            .contains_key("write_edge_table_ms"));
        assert!(output
            .manifest
            .compact_phase_timings
            .contains_key("write_cfg_link_table_ms"));
        assert!(output
            .manifest
            .compact_phase_timings
            .contains_key("write_callsite_table_ms"));
        assert!(output
            .manifest
            .compact_phase_timings
            .contains_key("write_call_argument_table_ms"));
        assert!(output
            .manifest
            .compact_phase_timings
            .contains_key("write_call_resolution_table_ms"));
        assert!(output
            .manifest
            .compact_phase_timings
            .contains_key("integrity_ms"));
        assert!(output
            .manifest
            .compact_phase_timings
            .contains_key("total_ms"));
        assert_eq!(
            output
                .manifest
                .compact_phase_timings
                .get("write_node_keyset_ms"),
            Some(&0)
        );
        assert_eq!(
            output
                .manifest
                .compact_phase_timings
                .get("write_edge_keyset_ms"),
            Some(&0)
        );
        assert_eq!(
            output
                .manifest
                .compact_phase_timings
                .get("write_cfg_link_keyset_ms"),
            Some(&0)
        );
        let compact_manifest =
            read_json::<TraceCompactManifest>(&output.outputs.compact.manifest).unwrap();
        assert!(!compact_manifest.keysets_emitted);
        assert!(!compact_manifest
            .artifacts
            .contains_key("node_keyset_sha256"));
        assert!(!compact_manifest
            .artifacts
            .contains_key("edge_keyset_sha256"));
        assert!(!compact_manifest
            .artifacts
            .contains_key("cfg_link_keyset_sha256"));
        assert!(!compact_manifest
            .binary_tables
            .contains_key("node_keyset_sha256"));
        assert!(!compact_manifest
            .binary_tables
            .contains_key("edge_keyset_sha256"));
        assert!(!compact_manifest
            .binary_tables
            .contains_key("cfg_link_keyset_sha256"));
        assert_eq!(
            compact_manifest
                .binary_tables
                .get("node_table_bin")
                .unwrap()
                .record_kind,
            TRACE_NODE_RECORD_KIND
        );
        assert_eq!(
            compact_manifest
                .binary_tables
                .get("edge_table_bin")
                .unwrap()
                .record_kind,
            TRACE_EDGE_RECORD_KIND
        );
        assert_eq!(
            compact_manifest
                .binary_tables
                .get("cfg_link_table_bin")
                .unwrap()
                .record_kind,
            TRACE_CFG_LINK_RECORD_KIND
        );
        assert_eq!(
            compact_manifest
                .binary_tables
                .get("callsite_table_bin")
                .unwrap()
                .record_kind,
            TRACE_CALLSITE_RECORD_KIND
        );
        assert!(node_table_text.contains("occurrence:0"));
        assert!(node_table_text.contains("callee_boundary:"));
        assert!(edge_kinds.contains(&trace_edge_kind_code("cfg_element_contains_occurrence")));
        assert!(edge_kinds.contains(&trace_edge_kind_code("call_argument")));
        assert!(edge_kinds.contains(&trace_edge_kind_code("call_resolves_to_function")));
        assert!(edge_kinds.contains(&trace_edge_kind_code("call_resolves_to_boundary")));
        assert!(edge_kinds.contains(&trace_edge_kind_code("flow")));
        assert!(occurrence_trace.contains("\"occurrence_ordinal\":0"));
        assert!(occurrence_trace.contains("\"node_ordinal\""));
        assert_eq!(cfg_links.len(), 1);
        assert_eq!(cfg_links[0].line, 1);
        assert_eq!(cfg_links[0].column, 1);
        assert_eq!(
            cfg_links[0].flags & TRACE_FLAG_HAS_CFG_ELEMENT,
            TRACE_FLAG_HAS_CFG_ELEMENT
        );
        assert_eq!(callsites.len(), 3);
        assert!(callsites.iter().any(|callsite| callsite.arg_count == 2));
        assert_eq!(call_arguments.len(), 2);
        assert_eq!(call_arguments[0].arg_index, 0);
        assert_eq!(call_arguments[0].occurrence_ordinal, 0);
        assert_eq!(call_arguments[1].arg_index, 1);
        assert_eq!(call_arguments[1].occurrence_ordinal, 1);
        assert!(call_resolutions
            .iter()
            .any(
                |resolution| resolution.target_kind == TRACE_CALL_TARGET_FUNCTION
                    && resolution.reason == TRACE_CALL_REASON_DIRECT
            ));
        assert!(call_resolutions
            .iter()
            .any(
                |resolution| resolution.target_kind == TRACE_CALL_TARGET_BOUNDARY
                    && resolution.reason == TRACE_CALL_REASON_EXTERNAL_OR_UNINDEXED
            ));
        assert!(call_resolutions
            .iter()
            .any(
                |resolution| resolution.target_kind == TRACE_CALL_TARGET_BOUNDARY
                    && resolution.reason == TRACE_CALL_REASON_MISSING_CALLEE_USR
            ));
        assert!(boundary_index.contains("\"reason\":\"external_or_unindexed\""));
        assert!(boundary_index.contains("\"reason\":\"missing_callee_usr\""));
    }

    #[test]
    fn trace_graph_emit_keysets_writes_digest_keysets() {
        let fixture = trace_fixture("trace-graph-keysets", TraceFixtureEdit::None);

        let output = build_trace_graph(&TraceGraphRequest {
            program_graph_manifest: fixture.program_graph_manifest,
            out_dir: fixture.root.join("trace"),
            emit_audit_jsonl: false,
            emit_keysets: true,
        })
        .unwrap();

        assert!(output.manifest.trace_keysets_emitted);
        assert!(output
            .manifest
            .compact_phase_timings
            .contains_key("write_node_keyset_ms"));
        let compact_manifest =
            read_json::<TraceCompactManifest>(&output.outputs.compact.manifest).unwrap();
        assert!(compact_manifest.keysets_emitted);
        assert!(compact_manifest
            .artifacts
            .contains_key("node_keyset_sha256"));
        assert!(compact_manifest
            .artifacts
            .contains_key("edge_keyset_sha256"));
        assert!(compact_manifest
            .artifacts
            .contains_key("cfg_link_keyset_sha256"));

        let node_keyset = read_digest_keyset(
            &output.outputs.compact.node_keyset_sha256,
            TRACE_NODE_KEYSET_RECORD_KIND,
            trace_binary_schema_hash(TRACE_NODE_KEYSET_SCHEMA),
        );
        assert!(node_keyset.contains(&sha256_digest_bytes("occurrence:0")));
        let edge_keyset = read_digest_keyset(
            &output.outputs.compact.edge_keyset_sha256,
            TRACE_EDGE_KEYSET_RECORD_KIND,
            trace_binary_schema_hash(TRACE_EDGE_KEYSET_SCHEMA),
        );
        assert!(edge_keyset.contains(&sha256_digest_bytes("trace:flow:flow:e0")));
        let cfg_link_keyset = read_digest_keyset(
            &output.outputs.compact.cfg_link_keyset_sha256,
            TRACE_CFG_LINK_KEYSET_RECORD_KIND,
            trace_binary_schema_hash(TRACE_CFG_LINK_KEYSET_SCHEMA),
        );
        assert!(cfg_link_keyset.contains(&sha256_digest_bytes("cfg_element:el:0")));
    }

    #[test]
    fn trace_graph_default_build_removes_stale_keysets() {
        let fixture = trace_fixture("trace-graph-stale-keysets", TraceFixtureEdit::None);
        let out_dir = fixture.root.join("trace");
        build_trace_graph(&TraceGraphRequest {
            program_graph_manifest: fixture.program_graph_manifest.clone(),
            out_dir: out_dir.clone(),
            emit_audit_jsonl: false,
            emit_keysets: true,
        })
        .unwrap();
        assert!(out_dir
            .join("trace_compact/node_keyset.sha256.bin")
            .exists());
        assert!(out_dir
            .join("trace_compact/edge_keyset.sha256.bin")
            .exists());
        assert!(out_dir
            .join("trace_compact/cfg_link_keyset.sha256.bin")
            .exists());

        let output = build_trace_graph(&TraceGraphRequest {
            program_graph_manifest: fixture.program_graph_manifest,
            out_dir,
            emit_audit_jsonl: false,
            emit_keysets: false,
        })
        .unwrap();

        assert!(!output.outputs.compact.node_keyset_sha256.exists());
        assert!(!output.outputs.compact.edge_keyset_sha256.exists());
        assert!(!output.outputs.compact.cfg_link_keyset_sha256.exists());
        assert!(!output.manifest.trace_keysets_emitted);
        let compact_manifest =
            read_json::<TraceCompactManifest>(&output.outputs.compact.manifest).unwrap();
        assert!(!compact_manifest.keysets_emitted);
        assert!(!compact_manifest
            .artifacts
            .contains_key("node_keyset_sha256"));
        assert!(!compact_manifest
            .artifacts
            .contains_key("edge_keyset_sha256"));
        assert!(!compact_manifest
            .artifacts
            .contains_key("cfg_link_keyset_sha256"));
    }

    #[test]
    fn trace_graph_rejects_failed_program_graph_manifest() {
        let fixture = trace_fixture(
            "trace-graph-failed-program",
            TraceFixtureEdit::FailedProgramGraph,
        );

        let error = build_trace_graph(&TraceGraphRequest {
            program_graph_manifest: fixture.program_graph_manifest,
            out_dir: fixture.root.join("trace"),
            emit_audit_jsonl: false,
            emit_keysets: false,
        })
        .unwrap_err();

        let TraceGraphError::Gate { diagnostics } = error else {
            panic!("expected trace gate error");
        };
        assert!(diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind == "program_graph_not_succeeded"));
    }

    #[test]
    fn trace_integrity_hard_fails_missing_cfg_element_endpoint() {
        let fixture = trace_fixture(
            "trace-graph-missing-cfg-element",
            TraceFixtureEdit::MissingCfgElementBinding,
        );

        let error = build_trace_graph(&TraceGraphRequest {
            program_graph_manifest: fixture.program_graph_manifest,
            out_dir: fixture.root.join("trace"),
            emit_audit_jsonl: false,
            emit_keysets: false,
        })
        .unwrap_err();

        let TraceGraphError::Gate { diagnostics } = error else {
            panic!("expected trace gate error");
        };
        assert!(diagnostics.iter().any(|diagnostic| {
            diagnostic.kind == "trace_graph_edge_missing_endpoint"
                || diagnostic.kind == "trace_graph_unanchored_component"
        }));
    }

    #[test]
    fn trace_integrity_rejects_edge_ordinal_out_of_range() {
        let fixture = trace_fixture("trace-graph-bad-edge-ordinal", TraceFixtureEdit::None);
        let output = build_trace_graph(&TraceGraphRequest {
            program_graph_manifest: fixture.program_graph_manifest,
            out_dir: fixture.root.join("trace"),
            emit_audit_jsonl: false,
            emit_keysets: false,
        })
        .unwrap();
        write_edge_table_test(
            &output.outputs.compact.edge_table_bin,
            &[(0, 0, 999, "flow", Some("corrupt"))],
        );

        let summary = trace_component_summary(&output.outputs).unwrap();

        assert_eq!(summary.graph_edge_missing_endpoint_count, 1);
    }

    #[test]
    fn trace_integrity_reports_unanchored_compact_component() {
        let fixture = trace_fixture("trace-graph-unanchored-component", TraceFixtureEdit::None);
        let output = build_trace_graph(&TraceGraphRequest {
            program_graph_manifest: fixture.program_graph_manifest,
            out_dir: fixture.root.join("trace"),
            emit_audit_jsonl: false,
            emit_keysets: false,
        })
        .unwrap();
        write_node_table_test(
            &output.outputs.compact.node_table_bin,
            &[
                (0, "occurrence", "occurrence:0", Some("0")),
                (1, "occurrence", "occurrence:1", Some("1")),
            ],
        );
        write_edge_table_test(
            &output.outputs.compact.edge_table_bin,
            &[(0, 0, 1, "flow", Some("flow:e0"))],
        );

        let summary = trace_component_summary(&output.outputs).unwrap();

        assert_eq!(summary.unanchored_component_count, 1);
    }

    #[test]
    fn trace_binary_table_rejects_legacy_magic_count_header() {
        let root = tempfile_dir("trace-legacy-bin-header");
        let path = root.join("node_table.bin");
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"TGNODE1\0");
        bytes.extend_from_slice(&0_u64.to_le_bytes());
        fs::write(&path, bytes).unwrap();

        let error = read_binary_table_count(
            &path,
            TRACE_NODE_RECORD_KIND,
            trace_binary_schema_hash(TRACE_NODE_TABLE_SCHEMA),
        )
        .unwrap_err();

        assert!(matches!(error, TraceGraphError::InvalidArtifact(_)));
    }

    #[test]
    fn trace_cfg_link_table_rejects_wrong_record_kind_and_bad_count() {
        let root = tempfile_dir("trace-cfg-link-bin-header");
        let path = root.join("cfg_link_table.bin");
        write_fixed_table_test(
            &path,
            TRACE_CFG_LINK_RECORD_KIND,
            TRACE_CFG_LINK_RECORD_SIZE,
            TRACE_CFG_LINK_TABLE_SCHEMA,
            &[cfg_link_record_bytes(CfgLinkRecord {
                cfg_element_ordinal: 1,
                cfg_block_ordinal: 2,
                function_ordinal: 3,
                tu_id_or_unknown: 4,
                source_file_hash_ordinal: 5,
                line: 6,
                column: 7,
                flags: TRACE_FLAG_HAS_CFG_ELEMENT,
            })],
            Some(1),
        );

        let wrong_kind = read_binary_table_count(
            &path,
            TRACE_CALLSITE_RECORD_KIND,
            trace_binary_schema_hash(TRACE_CALLSITE_TABLE_SCHEMA),
        )
        .unwrap_err();
        assert!(matches!(wrong_kind, TraceGraphError::InvalidArtifact(_)));

        write_fixed_table_test(
            &path,
            TRACE_CFG_LINK_RECORD_KIND,
            TRACE_CFG_LINK_RECORD_SIZE,
            TRACE_CFG_LINK_TABLE_SCHEMA,
            &[cfg_link_record_bytes(CfgLinkRecord {
                cfg_element_ordinal: 1,
                cfg_block_ordinal: 2,
                function_ordinal: 3,
                tu_id_or_unknown: 4,
                source_file_hash_ordinal: 5,
                line: 6,
                column: 7,
                flags: TRACE_FLAG_HAS_CFG_ELEMENT,
            })],
            Some(2),
        );
        let bad_count = read_binary_table_count(
            &path,
            TRACE_CFG_LINK_RECORD_KIND,
            trace_binary_schema_hash(TRACE_CFG_LINK_TABLE_SCHEMA),
        )
        .unwrap_err();
        assert!(matches!(bad_count, TraceGraphError::InvalidArtifact(_)));
    }

    #[test]
    fn trace_graph_emit_audit_jsonl_writes_audit_indexes() {
        let fixture = trace_fixture("trace-graph-audit-jsonl", TraceFixtureEdit::None);

        let output = build_trace_graph(&TraceGraphRequest {
            program_graph_manifest: fixture.program_graph_manifest,
            out_dir: fixture.root.join("trace"),
            emit_audit_jsonl: true,
            emit_keysets: false,
        })
        .unwrap();

        assert!(output.outputs.compact.callsite_trace_index.exists());
        assert!(output.outputs.compact.cfg_link_index.exists());
        assert!(!output.outputs.compact.node_keyset_sha256.exists());
        assert!(!output.outputs.compact.edge_keyset_sha256.exists());
        assert!(!output.outputs.compact.cfg_link_keyset_sha256.exists());
        assert!(
            fs::read_to_string(&output.outputs.compact.callsite_trace_index)
                .unwrap()
                .contains("\"callee_resolution\":\"direct\"")
        );
        assert!(fs::read_to_string(&output.outputs.compact.cfg_link_index)
            .unwrap()
            .contains("\"kind\":\"cfg_successor\""));
    }

    struct TraceFixture {
        root: PathBuf,
        program_graph_manifest: PathBuf,
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum TraceFixtureEdit {
        None,
        FailedProgramGraph,
        MissingCfgElementBinding,
    }

    fn trace_fixture(name: &str, edit: TraceFixtureEdit) -> TraceFixture {
        let root = tempfile_dir(name);
        let flow_dir = root.join("flow");
        let graph_dir = root.join("graph");
        let compact_dir = graph_dir.join("occurrence_compact");
        fs::create_dir_all(&flow_dir).unwrap();
        fs::create_dir_all(&compact_dir).unwrap();
        let verified_outputs = VerifiedFlowOutputPaths::under(&root);
        let program_outputs = ProgramGraphOutputPaths::under(&graph_dir);

        let range = test_range();
        write_jsonl_test(
            &program_outputs.function_index,
            &[
                json!({
                    "function_id": "fn:caller",
                    "tu_id": 0,
                    "usr": "usr:caller",
                    "qualified_name": "caller",
                    "display_name": "caller",
                }),
                json!({
                    "function_id": "fn:callee",
                    "tu_id": 0,
                    "usr": "usr:callee",
                    "qualified_name": "callee",
                    "display_name": "callee",
                }),
            ],
        );
        write_jsonl_test(
            &program_outputs.cfg_index,
            &[json!({
                "kind": "block",
                "block_id": "fn:caller:cfg:0",
                "function_id": "fn:caller",
                "tu_id": 0,
            })],
        );
        write_occurrence_id_table(
            &program_outputs.occurrence_compact.id_table,
            &["occ:a", "occ:b"],
        );
        write_jsonl_test(
            &program_outputs.occurrence_compact.trace_rows,
            &[
                json!({
                    "ordinal": 0,
                    "tu_id": 0,
                    "function_id": "fn:caller",
                    "cfg_block_id": "fn:caller:cfg:0",
                    "cfg_element_id": if edit == TraceFixtureEdit::MissingCfgElementBinding { "missing-el" } else { "el:0" },
                    "role": "read",
                    "file_id": "file:0",
                    "line": 1,
                    "column": 1,
                    "confidence": "compiler_ast",
                }),
                json!({
                    "ordinal": 1,
                    "tu_id": 0,
                    "function_id": "fn:caller",
                    "cfg_block_id": "fn:caller:cfg:0",
                    "cfg_element_id": "el:0",
                    "role": "write",
                    "file_id": "file:0",
                    "line": 1,
                    "column": 5,
                    "confidence": "compiler_ast",
                }),
            ],
        );
        write_jsonl_test(&program_outputs.occurrence_compact.source_files, &[]);
        write_json_pretty_test(
            &program_outputs.occurrence_compact.manifest,
            &json!({"schema_version": 1}),
        );
        write_jsonl_test(
            &flow_dir.join("cfg_elements.jsonl"),
            &[json!({
                "element_id": "el:0",
                "function_id": "fn:caller",
                "block_id": "fn:caller:cfg:0",
                "tu_id": 0,
                "statement_kind": "stmt:CallExpr",
                "path": root.join("main.cc"),
                "relative_path": "main.cc",
                "range": range,
            })],
        );
        write_jsonl_test(
            &flow_dir.join("cfg_edges.jsonl"),
            &[json!({
                "edge_id": "cfg:e0",
                "function_id": "fn:caller",
                "tu_id": 0,
                "from_block_id": "fn:caller:cfg:0",
                "to_block_id": "fn:caller:cfg:0",
            })],
        );
        write_jsonl_test(
            &flow_dir.join("flow_edges.jsonl"),
            &[json!({
                "edge_id": "flow:e0",
                "tu_id": 0,
                "kind": "assignment",
                "from_occurrence_id": "occ:a",
                "to_occurrence_id": "occ:b",
                "evidence_path": root.join("main.cc"),
                "evidence_range": range,
                "confidence": "compiler_ast",
                "cfg_block_id": "fn:caller:cfg:0",
                "cfg_element_id": "el:0",
            })],
        );
        write_jsonl_test(
            &flow_dir.join("call_facts.jsonl"),
            &[
                json!({
                    "call_id": "call:direct",
                    "tu_id": 0,
                    "callee_usr": "usr:callee",
                    "callee_name": "callee",
                    "enclosing_function_id": "fn:caller",
                    "argument_occurrence_ids": ["occ:a", "occ:b"],
                    "path": root.join("main.cc"),
                    "relative_path": "main.cc",
                    "range": range,
                    "confidence": "compiler_ast",
                    "cfg_block_id": "fn:caller:cfg:0",
                    "cfg_element_id": "el:0",
                }),
                json!({
                    "call_id": "call:external",
                    "tu_id": 0,
                    "callee_usr": "usr:external",
                    "callee_name": "external",
                    "enclosing_function_id": "fn:caller",
                    "argument_occurrence_ids": [],
                    "path": root.join("main.cc"),
                    "relative_path": "main.cc",
                    "range": range,
                    "confidence": "compiler_ast",
                    "cfg_block_id": "fn:caller:cfg:0",
                    "cfg_element_id": "el:0",
                }),
                json!({
                    "call_id": "call:missing",
                    "tu_id": 0,
                    "callee_usr": Value::Null,
                    "callee_name": "indirect",
                    "enclosing_function_id": "fn:caller",
                    "argument_occurrence_ids": [],
                    "path": root.join("main.cc"),
                    "relative_path": "main.cc",
                    "range": range,
                    "confidence": "compiler_ast",
                    "cfg_block_id": "fn:caller:cfg:0",
                    "cfg_element_id": "el:0",
                }),
            ],
        );
        write_jsonl_test(
            &flow_dir.join("symbol_occurrences.jsonl"),
            &[json!({"occurrence_id": "not-used-by-trace-graph"})],
        );

        let verified_manifest = VerifiedPipelineManifest {
            schema_version: VERIFIED_FLOW_SCHEMA_VERSION,
            pipeline: "verified-dump-flow-facts".to_string(),
            status: VerifiedPipelineStatus::Succeeded,
            failure_reason: None,
            project_root: root.clone(),
            compdb: root.join("compile_commands.json"),
            runner: ReverseCompileRunner::Native,
            outputs: verified_outputs,
            verify: None,
            flow: None,
            artifacts: verified_artifacts(&flow_dir),
        };
        let verified_manifest_path = root.join("verified_pipeline_manifest.json");
        write_json_pretty_test(&verified_manifest_path, &verified_manifest);

        let artifact_sha256 = program_artifact_hashes(&program_outputs);
        let program_manifest = ProgramGraphManifest {
            schema_version: PROGRAM_GRAPH_SCHEMA_VERSION,
            graph_type: "compiler_verified_program_graph".to_string(),
            status: if edit == TraceFixtureEdit::FailedProgramGraph {
                ProgramGraphStatus::Failed
            } else {
                ProgramGraphStatus::Succeeded
            },
            failure_reason: None,
            input_verified_pipeline_manifest: verified_manifest_path.clone(),
            input_verified_pipeline_manifest_sha256: sha256(&verified_manifest_path),
            input_verified_tu_plan_sha256: None,
            input_flow_manifest_sha256: None,
            outputs: program_outputs.clone(),
            tu_count: 1,
            function_count: 2,
            cfg_block_count: 1,
            cfg_edge_count: 1,
            cfg_element_count: 1,
            occurrence_count: 2,
            occurrence_compact_cache_status: Some(OccurrenceCompactCacheStatus::Generated),
            occurrence_compact_manifest: Some(program_outputs.occurrence_compact.manifest.clone()),
            occurrence_compact_artifacts: BTreeMap::new(),
            callsite_count: 3,
            unknown_call_target_count: 2,
            unknown_call_target_by_reason: BTreeMap::new(),
            missing_flow_endpoint_occurrence_count: 0,
            missing_call_argument_occurrence_count: 0,
            symbol_count: 2,
            flow_edge_count: 1,
            node_count: 0,
            edge_count: 0,
            integrity_report: None,
            integrity_status: None,
            blocking_defect_count: 0,
            unanchored_component_count: 0,
            boundary_candidate_count: 2,
            callee_boundary_candidate_by_reason: BTreeMap::new(),
            integrity: Some(ProgramGraphIntegritySummary::default()),
            quality: ProgramGraphQuality::default(),
            phase_timings: Vec::new(),
            artifact_bytes: BTreeMap::new(),
            artifact_sha256,
            row_counts: BTreeMap::new(),
            derived_indexes: BTreeMap::from([
                (
                    "occurrence_id_table".to_string(),
                    ProgramGraphDerivedIndex {
                        path: program_outputs.occurrence_compact.id_table.clone(),
                        derived_from: vec!["flow/symbol_occurrences.jsonl".to_string()],
                    },
                ),
                (
                    "occurrence_trace_rows".to_string(),
                    ProgramGraphDerivedIndex {
                        path: program_outputs.occurrence_compact.trace_rows.clone(),
                        derived_from: vec!["flow/symbol_occurrences.jsonl".to_string()],
                    },
                ),
            ]),
        };
        let program_graph_manifest = graph_dir.join("program_graph_manifest.json");
        write_json_pretty_test(&program_graph_manifest, &program_manifest);
        TraceFixture {
            root,
            program_graph_manifest,
        }
    }

    fn verified_artifacts(flow_dir: &Path) -> BTreeMap<String, VerifiedArtifact> {
        [
            "cfg_edges",
            "cfg_elements",
            "call_facts",
            "flow_edges",
            "symbol_occurrences",
        ]
        .into_iter()
        .map(|key| {
            let path = flow_dir.join(format!("{key}.jsonl"));
            (
                key.to_string(),
                VerifiedArtifact {
                    path: path.clone(),
                    sha256: sha256(&path),
                    bytes: Some(fs::metadata(&path).unwrap().len()),
                    row_count: Some(fs::read_to_string(&path).unwrap().lines().count()),
                },
            )
        })
        .collect()
    }

    fn program_artifact_hashes(outputs: &ProgramGraphOutputPaths) -> BTreeMap<String, String> {
        [
            ("function_index", outputs.function_index.clone()),
            ("cfg_index", outputs.cfg_index.clone()),
            (
                "occurrence_id_table",
                outputs.occurrence_compact.id_table.clone(),
            ),
            (
                "occurrence_trace_rows",
                outputs.occurrence_compact.trace_rows.clone(),
            ),
        ]
        .into_iter()
        .map(|(key, path)| (key.to_string(), sha256(&path)))
        .collect()
    }

    fn write_occurrence_id_table(path: &Path, ids: &[&str]) {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"PGOIDT1\0");
        bytes.extend_from_slice(&(ids.len() as u64).to_le_bytes());
        for id in ids {
            bytes.extend_from_slice(&(id.len() as u32).to_le_bytes());
            bytes.extend_from_slice(id.as_bytes());
        }
        fs::write(path, bytes).unwrap();
    }

    fn write_node_table_test(path: &Path, rows: &[(usize, &str, &str, Option<&str>)]) {
        let mut sink = TraceNodeTableSink::create(path).unwrap();
        for (ordinal, kind, node_id, primary_id) in rows {
            sink.push(TraceNodeTableRecord {
                ordinal: *ordinal,
                kind,
                node_id,
                primary_id: *primary_id,
            });
        }
        sink.finish().unwrap();
    }

    fn write_edge_table_test(path: &Path, rows: &[(usize, usize, usize, &str, Option<&str>)]) {
        let mut sink = TraceEdgeTableSink::create(path).unwrap();
        for (edge_ordinal, from_ordinal, to_ordinal, kind, payload_ref) in rows {
            sink.push(TraceEdgeTableRecord {
                edge_ordinal: *edge_ordinal,
                from_ordinal: *from_ordinal,
                to_ordinal: *to_ordinal,
                kind,
                payload_ref: *payload_ref,
            });
        }
        sink.finish().unwrap();
    }

    fn cfg_link_record_bytes(record: CfgLinkRecord) -> Vec<u8> {
        record.encode(Path::new("cfg_link_table.bin")).unwrap()
    }

    fn write_fixed_table_test(
        path: &Path,
        record_kind: u32,
        record_size: u32,
        schema: &str,
        rows: &[Vec<u8>],
        record_count_override: Option<u64>,
    ) {
        let payload = rows.concat();
        let payload_digest = Sha256::digest(&payload);
        let mut payload_hash = [0_u8; 32];
        payload_hash.copy_from_slice(&payload_digest);
        let mut bytes = Vec::new();
        write_trace_binary_header(
            &mut bytes,
            path,
            record_kind,
            record_size,
            record_count_override.unwrap_or(rows.len() as u64),
            trace_binary_schema_hash(schema),
            payload_hash,
        )
        .unwrap();
        bytes.extend_from_slice(&payload);
        fs::write(path, bytes).unwrap();
    }

    fn read_digest_keyset(path: &Path, record_kind: u32, schema_hash: [u8; 32]) -> Vec<[u8; 32]> {
        let bytes = fs::read(path).unwrap();
        let header = read_binary_header(path, &bytes, record_kind, schema_hash).unwrap();
        assert_eq!(
            bytes.len(),
            TRACE_BINARY_HEADER_LEN + header.record_count * 32
        );
        bytes[TRACE_BINARY_HEADER_LEN..]
            .chunks_exact(32)
            .map(|chunk| {
                let mut digest = [0_u8; 32];
                digest.copy_from_slice(chunk);
                digest
            })
            .collect()
    }

    fn test_range() -> Value {
        json!({
            "start": {"line": 1, "column": 1, "offset": 0},
            "end": {"line": 1, "column": 5, "offset": 4}
        })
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
