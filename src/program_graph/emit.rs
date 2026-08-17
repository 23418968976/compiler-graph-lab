use super::facts::FlowFactTables;
use super::io::{append_file, remove_if_exists, JsonlSink};
use super::{GraphCounts, ProgramGraphError, ProgramGraphOutputPaths};
use crate::verified_flow::VerifiedTuPlan;
use serde_json::json;
use std::path::PathBuf;

pub(super) fn write_graph_files(
    outputs: &ProgramGraphOutputPaths,
    tu_plan: &VerifiedTuPlan,
    facts: &mut FlowFactTables,
) -> Result<GraphCounts, ProgramGraphError> {
    let mut nodes = JsonlSink::create(&outputs.nodes)?;
    let mut edges = JsonlSink::create(&outputs.edges)?;
    let mut tu_index = JsonlSink::create(&outputs.tu_index)?;
    let mut function_index = JsonlSink::create(&outputs.function_index)?;
    let mut cfg_index = JsonlSink::create(&outputs.cfg_index)?;
    let mut symbol_index = JsonlSink::create(&outputs.symbol_index)?;

    for unit in &tu_plan.translation_units {
        let node_id = format!("tu:{}", unit.index);
        nodes.push(json!({
            "node_id": node_id,
            "kind": "translation_unit",
            "tu_id": unit.index,
            "path": unit.file,
        }));
        tu_index.push(json!({
            "tu_id": unit.index,
            "path": unit.file,
            "working_dir": unit.working_dir,
            "compiler_kind": unit.compiler_kind,
            "trusted_compiler": unit.trusted_compiler,
        }));
    }

    for function in &facts.functions {
        let Some(function_id) = function.function_id.as_deref() else {
            continue;
        };
        let node_id = format!("function:{function_id}");
        nodes.push(json!({
            "node_id": node_id,
            "kind": "function",
            "function_id": function_id,
            "tu_id": function.tu_id,
            "path": function.path,
            "range": function.range,
            "usr": function.usr,
            "qualified_name": function.qualified_name,
            "display_name": function.display_name,
        }));
        function_index.push(json!({
            "function_id": function_id,
            "tu_id": function.tu_id,
            "path": function.path,
            "range": function.range,
            "usr": function.usr,
            "qualified_name": function.qualified_name,
            "display_name": function.display_name,
        }));
        if let Some(tu_id) = function.tu_id {
            edges.push(json!({
                "edge_id": format!("contains:tu:{tu_id}:function:{function_id}"),
                "kind": "tu_contains_function",
                "from": format!("tu:{tu_id}"),
                "to": node_id,
            }));
        }
    }

    for block in &facts.cfg_blocks {
        let Some(block_id) = block.block_id.as_deref() else {
            continue;
        };
        let node_id = format!("cfg_block:{block_id}");
        nodes.push(json!({
            "node_id": node_id,
            "kind": "cfg_block",
            "block_id": block_id,
            "function_id": block.function_id,
            "tu_id": block.tu_id,
            "path": block.path,
            "range": block.range,
            "synthetic": block.synthetic,
        }));
        cfg_index.push(json!({
            "kind": "block",
            "block_id": block_id,
            "function_id": block.function_id,
            "tu_id": block.tu_id,
            "path": block.path,
            "range": block.range,
            "synthetic": block.synthetic,
        }));
        if let Some(function_id) = block.function_id.as_deref() {
            edges.push(json!({
                "edge_id": format!("contains:function:{function_id}:cfg_block:{block_id}"),
                "kind": "function_contains_cfg_block",
                "from": format!("function:{function_id}"),
                "to": node_id,
            }));
        }
    }

    for cfg_edge in &facts.cfg_edges {
        let Some(edge_id) = cfg_edge.edge_id.as_deref() else {
            continue;
        };
        let Some(from_block_id) = cfg_edge.from_block_id.as_deref() else {
            continue;
        };
        let Some(to_block_id) = cfg_edge.to_block_id.as_deref() else {
            continue;
        };
        edges.push(json!({
            "edge_id": format!("cfg:{edge_id}"),
            "kind": "cfg_successor",
            "from": format!("cfg_block:{from_block_id}"),
            "to": format!("cfg_block:{to_block_id}"),
            "function_id": cfg_edge.function_id,
            "tu_id": cfg_edge.tu_id,
        }));
    }

    for occurrence_id in facts.symbol_refs() {
        let occurrence_id = occurrence_id.as_ref();
        let node_id = format!("symbol:{occurrence_id}");
        nodes.push(json!({
            "node_id": node_id,
            "kind": "flow_symbol_ref",
            "occurrence_id": occurrence_id,
            "source": "flow_edge_endpoint",
        }));
        symbol_index.push(json!({
            "occurrence_id": occurrence_id,
            "source": "flow_edge_endpoint",
        }));
    }

    let node_count = nodes.finish()?;
    let mut edge_count = edges.finish()?;
    edge_count += append_file(&staged_flow_edges_path(outputs), &outputs.edges)?;
    remove_if_exists(&staged_flow_edges_path(outputs))?;
    tu_index.finish()?;
    function_index.finish()?;
    cfg_index.finish()?;
    symbol_index.finish()?;
    Ok(GraphCounts {
        node_count,
        edge_count,
    })
}

pub(super) fn staged_flow_edges_path(outputs: &ProgramGraphOutputPaths) -> PathBuf {
    outputs.edges.with_file_name("edges.flow.tmp.jsonl")
}
