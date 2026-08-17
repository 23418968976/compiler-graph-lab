use super::facts::{CallFactLite, FlowEdgeLite, FlowFactTables};
use super::io::{for_each_jsonl_typed, write_json_pretty};
use super::occurrence_compact::read_keyset;
use super::{
    GraphCounts, ProgramGraphError, ProgramGraphIntegrityOutput, ProgramGraphIntegrityStatus,
    ProgramGraphIntegritySummary, ProgramGraphOutputPaths, PROGRAM_GRAPH_SCHEMA_VERSION,
};
use crate::verified_flow::VerifiedTuPlan;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

pub(super) fn write_program_graph_integrity(
    outputs: &ProgramGraphOutputPaths,
    tu_plan: &VerifiedTuPlan,
    facts: &FlowFactTables,
    counts: GraphCounts,
) -> Result<ProgramGraphIntegrityOutput, ProgramGraphError> {
    let summary = compute_integrity(outputs, tu_plan, facts, counts)?;
    let status = if summary.blocking_defect_count > 0 {
        ProgramGraphIntegrityStatus::Failed
    } else {
        ProgramGraphIntegrityStatus::Passed
    };
    let output = ProgramGraphIntegrityOutput {
        status,
        summary: summary.clone(),
    };
    let report = ProgramGraphIntegrityReport {
        schema_version: PROGRAM_GRAPH_SCHEMA_VERSION,
        report_type: "program_graph_integrity".to_string(),
        status,
        summary,
    };
    write_json_pretty(&outputs.integrity, &report)?;
    Ok(output)
}

fn compute_integrity(
    outputs: &ProgramGraphOutputPaths,
    tu_plan: &VerifiedTuPlan,
    facts: &FlowFactTables,
    counts: GraphCounts,
) -> Result<ProgramGraphIntegritySummary, ProgramGraphError> {
    let tu_ids = tu_plan
        .translation_units
        .iter()
        .map(|unit| unit.index as u64)
        .collect::<HashSet<_>>();
    let function_ids = facts
        .functions
        .iter()
        .filter_map(|function| function.function_id.as_deref())
        .collect::<HashSet<_>>();
    let function_usrs = facts
        .functions
        .iter()
        .filter_map(|function| function.usr.as_deref())
        .collect::<HashSet<_>>();
    let mut block_ids = HashSet::new();
    let mut block_to_function = HashMap::<&str, Option<&str>>::new();
    for block in &facts.cfg_blocks {
        if let Some(block_id) = block.block_id.as_deref() {
            block_ids.insert(block_id);
            block_to_function.insert(block_id, block.function_id.as_deref());
        }
    }

    let mut summary = ProgramGraphIntegritySummary {
        node_count: counts.node_count,
        edge_count: counts.edge_count,
        ..ProgramGraphIntegritySummary::default()
    };

    for function in &facts.functions {
        if !function.tu_id.is_some_and(|tu_id| tu_ids.contains(&tu_id)) {
            summary.orphan_function += 1;
        }
    }

    for block in &facts.cfg_blocks {
        let unknown_tu = !block.tu_id.is_some_and(|tu_id| tu_ids.contains(&tu_id));
        let unknown_function = !block
            .function_id
            .as_deref()
            .is_some_and(|id| function_ids.contains(id));
        if unknown_tu || unknown_function {
            summary.orphan_cfg_block += 1;
        }
    }

    for_each_jsonl_typed(
        &facts.cfg_elements_path,
        |element: CfgElementIntegrityRow| {
            let unknown_tu = !element.tu_id.is_some_and(|tu_id| tu_ids.contains(&tu_id));
            let unknown_function = !element
                .function_id
                .as_deref()
                .is_some_and(|id| function_ids.contains(id));
            let unknown_block = !element
                .block_id
                .as_deref()
                .is_some_and(|id| block_ids.contains(id));
            if unknown_tu || unknown_function || unknown_block {
                summary.orphan_cfg_element += 1;
            }
            Ok(())
        },
    )?;

    let occurrence_keyset = read_keyset(&outputs.occurrence_compact.keyset_sha256)?;
    for_each_jsonl_typed(&outputs.symbol_index, |symbol: SymbolIndexIntegrityRow| {
        match symbol.occurrence_id.as_deref() {
            Some(id) if occurrence_keyset.contains_occurrence_id(id) => {}
            _ => summary.orphan_occurrence += 1,
        }
        Ok(())
    })?;

    for_each_jsonl_typed(&facts.flow_edges_path, |edge: FlowEdgeLite| {
        for occurrence_id in [
            edge.from_occurrence_id.as_deref(),
            edge.to_occurrence_id.as_deref(),
        ] {
            match occurrence_id {
                Some(id) if occurrence_keyset.contains_occurrence_id(id) => {}
                _ => summary.orphan_occurrence += 1,
            }
        }

        let block_function = edge
            .cfg_block_id
            .as_deref()
            .and_then(|block_id| block_to_function.get(block_id).copied())
            .flatten();
        let missing_block = !edge
            .cfg_block_id
            .as_deref()
            .is_some_and(|block_id| block_ids.contains(block_id));
        let missing_element = !edge
            .cfg_element_id
            .as_deref()
            .is_some_and(|element_id| facts.cfg_element_ids.contains(element_id));
        if missing_block || missing_element {
            summary.flow_edge_without_cfg += 1;
        }
        if missing_block || !block_function.is_some_and(|id| function_ids.contains(id)) {
            summary.flow_edge_without_function += 1;
        }
        Ok(())
    })?;

    let mut boundary_candidates = BTreeMap::<String, usize>::new();
    for_each_jsonl_typed(&facts.call_facts_path, |call: CallFactLite| {
        for occurrence_id in &call.argument_occurrence_ids {
            if !occurrence_keyset.contains_occurrence_id(occurrence_id) {
                summary.orphan_occurrence += 1;
            }
        }
        match call.callee_usr.as_deref().filter(|usr| !usr.is_empty()) {
            Some(usr) if function_usrs.contains(usr) => {}
            Some(_) => {
                summary.callee_without_function += 1;
                let reason =
                    callee_boundary_reason(call.callee_usr.as_deref(), call.callee_name.as_deref());
                *boundary_candidates.entry(reason.to_string()).or_insert(0) += 1;
            }
            None => {
                summary.callsite_without_callee += 1;
                *boundary_candidates
                    .entry("missing_callee_usr".to_string())
                    .or_insert(0) += 1;
            }
        }
        Ok(())
    })?;

    summary.boundary_candidate_count = boundary_candidates.values().sum();
    summary.callee_boundary_candidate_by_reason = boundary_candidates;
    let component_summary = graph_component_summary(outputs, &occurrence_keyset)?;
    summary.disconnected_component_count = component_summary.disconnected_component_count;
    summary.unanchored_component_count = component_summary.unanchored_component_count;
    summary.graph_edge_missing_endpoint_count = component_summary.graph_edge_missing_endpoint_count;
    summary.blocking_defect_count = summary.orphan_occurrence
        + summary.orphan_cfg_element
        + summary.orphan_cfg_block
        + summary.orphan_function
        + summary.flow_edge_without_cfg
        + summary.flow_edge_without_function
        + summary.unanchored_component_count
        + summary.graph_edge_missing_endpoint_count;
    Ok(summary)
}

fn graph_component_summary(
    outputs: &ProgramGraphOutputPaths,
    occurrence_keyset: &super::occurrence_compact::OccurrenceKeyset,
) -> Result<GraphComponentSummary, ProgramGraphError> {
    let mut node_ordinals = BTreeMap::<String, usize>::new();
    let mut anchored_nodes = BTreeSet::<usize>::new();
    for_each_jsonl_typed(&outputs.nodes, |node: GraphNodeRow| {
        if let Some(node_id) = node.node_id.as_deref() {
            let next = node_ordinals.len();
            let ordinal = *node_ordinals.entry(node_id.to_string()).or_insert(next);
            if node.is_anchor(occurrence_keyset) {
                anchored_nodes.insert(ordinal);
            }
        }
        Ok(())
    })?;

    if node_ordinals.is_empty() {
        return Ok(GraphComponentSummary::default());
    }

    let mut union_find = UnionFind::new(node_ordinals.len());
    let mut graph_edge_missing_endpoint_count = 0;
    for_each_jsonl_typed(&outputs.edges, |edge: GraphEdgeRow| {
        let Some(from) = edge
            .from
            .as_deref()
            .and_then(|id| node_ordinals.get(id))
            .copied()
        else {
            graph_edge_missing_endpoint_count += 1;
            return Ok(());
        };
        let Some(to) = edge
            .to
            .as_deref()
            .and_then(|id| node_ordinals.get(id))
            .copied()
        else {
            graph_edge_missing_endpoint_count += 1;
            return Ok(());
        };
        union_find.union(from, to);
        Ok(())
    })?;

    let mut roots = BTreeSet::new();
    let mut anchored_roots = BTreeSet::new();
    for index in 0..node_ordinals.len() {
        let root = union_find.find(index);
        roots.insert(root);
        if anchored_nodes.contains(&index) {
            anchored_roots.insert(root);
        }
    }
    Ok(GraphComponentSummary {
        disconnected_component_count: roots.len(),
        unanchored_component_count: roots.difference(&anchored_roots).count(),
        graph_edge_missing_endpoint_count,
    })
}

fn callee_boundary_reason(callee_usr: Option<&str>, callee_name: Option<&str>) -> &'static str {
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

#[derive(Debug, Serialize)]
struct ProgramGraphIntegrityReport {
    schema_version: u32,
    report_type: String,
    status: ProgramGraphIntegrityStatus,
    summary: ProgramGraphIntegritySummary,
}

#[derive(Debug, Deserialize)]
struct CfgElementIntegrityRow {
    function_id: Option<String>,
    block_id: Option<String>,
    tu_id: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct SymbolIndexIntegrityRow {
    occurrence_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GraphNodeRow {
    node_id: Option<String>,
    kind: Option<String>,
    occurrence_id: Option<String>,
}

impl GraphNodeRow {
    fn is_anchor(&self, occurrence_keyset: &super::occurrence_compact::OccurrenceKeyset) -> bool {
        match self.kind.as_deref() {
            Some("translation_unit" | "function" | "cfg_block") => true,
            Some("flow_symbol_ref") => self
                .occurrence_id
                .as_deref()
                .is_some_and(|id| occurrence_keyset.contains_occurrence_id(id)),
            _ => false,
        }
    }
}

#[derive(Debug, Deserialize)]
struct GraphEdgeRow {
    from: Option<String>,
    to: Option<String>,
}

#[derive(Debug, Default)]
struct GraphComponentSummary {
    disconnected_component_count: usize,
    unanchored_component_count: usize,
    graph_edge_missing_endpoint_count: usize,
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
