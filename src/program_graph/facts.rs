use super::io::read_jsonl_typed;
use super::{OccurrenceCompactCacheStatus, ProgramGraphArtifactInfo, ProgramGraphError};
use serde::Deserialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Path, PathBuf};
use std::rc::Rc;

#[derive(Debug, Clone)]
pub(super) struct FlowFactTables {
    pub(super) functions: Vec<FunctionLite>,
    pub(super) cfg_blocks: Vec<CfgBlockLite>,
    pub(super) cfg_edges: Vec<CfgEdgeLite>,
    pub(super) symbol_occurrences_path: PathBuf,
    pub(super) occurrence_count: usize,
    pub(super) occurrence_compact_cache_status: Option<OccurrenceCompactCacheStatus>,
    pub(super) occurrence_compact_manifest: Option<PathBuf>,
    pub(super) occurrence_compact_artifacts: BTreeMap<String, ProgramGraphArtifactInfo>,
    pub(super) call_facts_path: PathBuf,
    pub(super) callsite_count: usize,
    pub(super) unknown_call_target_count: usize,
    pub(super) unknown_call_target_by_reason: BTreeMap<String, usize>,
    pub(super) cfg_elements_path: PathBuf,
    pub(super) cfg_element_count: usize,
    pub(super) cfg_element_ids: HashSet<Rc<str>>,
    pub(super) flow_edges_path: PathBuf,
    pub(super) flow_edge_count: usize,
    pub(super) staged_flow_edge_count: usize,
    pub(super) symbol_refs: BTreeSet<Rc<str>>,
}

impl FlowFactTables {
    pub(super) fn read_from_artifacts(
        artifacts: &BTreeMap<String, PathBuf>,
    ) -> Result<Self, ProgramGraphError> {
        Ok(Self {
            functions: read_jsonl_typed(required_path(artifacts, "functions")?)?,
            cfg_blocks: read_jsonl_typed(required_path(artifacts, "cfg_blocks")?)?,
            cfg_edges: read_jsonl_typed(required_path(artifacts, "cfg_edges")?)?,
            symbol_occurrences_path: required_path(artifacts, "symbol_occurrences")?.to_path_buf(),
            occurrence_count: 0,
            occurrence_compact_cache_status: None,
            occurrence_compact_manifest: None,
            occurrence_compact_artifacts: BTreeMap::new(),
            call_facts_path: required_path(artifacts, "call_facts")?.to_path_buf(),
            callsite_count: 0,
            unknown_call_target_count: 0,
            unknown_call_target_by_reason: BTreeMap::new(),
            cfg_elements_path: required_path(artifacts, "cfg_elements")?.to_path_buf(),
            cfg_element_count: 0,
            cfg_element_ids: HashSet::new(),
            flow_edges_path: required_path(artifacts, "flow_edges")?.to_path_buf(),
            flow_edge_count: 0,
            staged_flow_edge_count: 0,
            symbol_refs: BTreeSet::new(),
        })
    }

    pub(super) fn symbol_refs(&self) -> &BTreeSet<Rc<str>> {
        &self.symbol_refs
    }

    pub(super) fn symbol_count(&self) -> usize {
        self.symbol_refs.len()
    }
}

#[derive(Debug, Clone, Deserialize)]
pub(super) struct FunctionLite {
    pub(super) function_id: Option<String>,
    pub(super) tu_id: Option<u64>,
    pub(super) usr: Option<String>,
    pub(super) qualified_name: Option<String>,
    pub(super) display_name: Option<String>,
    pub(super) path: Option<String>,
    pub(super) range: Option<Value>,
}

#[derive(Debug, Clone, Deserialize)]
pub(super) struct CfgBlockLite {
    pub(super) block_id: Option<String>,
    pub(super) function_id: Option<String>,
    pub(super) tu_id: Option<u64>,
    pub(super) path: Option<String>,
    pub(super) range: Option<Value>,
    pub(super) synthetic: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
pub(super) struct CfgEdgeLite {
    pub(super) edge_id: Option<String>,
    pub(super) function_id: Option<String>,
    pub(super) tu_id: Option<u64>,
    pub(super) from_block_id: Option<String>,
    pub(super) to_block_id: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub(super) struct CfgElementLite {
    pub(super) element_id: Option<String>,
    pub(super) function_id: Option<String>,
    pub(super) block_id: Option<String>,
    pub(super) tu_id: Option<u64>,
    pub(super) path: Option<String>,
    pub(super) range: Option<Value>,
}

#[derive(Debug, Clone, Deserialize)]
pub(super) struct SymbolOccurrenceLite {
    pub(super) occurrence_id: Option<String>,
    pub(super) tu_id: Option<u64>,
    pub(super) role: Option<String>,
    pub(super) access_path: Option<String>,
    pub(super) enclosing_function_id: Option<String>,
    pub(super) path: Option<String>,
    pub(super) relative_path: Option<String>,
    pub(super) range: Option<Value>,
    pub(super) confidence: Option<String>,
    pub(super) cfg_block_id: Option<String>,
    pub(super) cfg_element_id: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub(super) struct CallFactLite {
    pub(super) call_id: Option<String>,
    pub(super) tu_id: Option<u64>,
    pub(super) callee_usr: Option<String>,
    pub(super) callee_name: Option<String>,
    pub(super) enclosing_function_id: Option<String>,
    #[serde(default)]
    pub(super) argument_occurrence_ids: Vec<String>,
    pub(super) path: Option<String>,
    pub(super) relative_path: Option<String>,
    pub(super) range: Option<Value>,
    pub(super) confidence: Option<String>,
    pub(super) cfg_block_id: Option<String>,
    pub(super) cfg_element_id: Option<String>,
    pub(super) collector: Option<String>,
    pub(super) collection_status: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub(super) struct FlowEdgeLite {
    pub(super) edge_id: Option<String>,
    pub(super) tu_id: Option<u64>,
    pub(super) kind: Option<String>,
    pub(super) from_occurrence_id: Option<String>,
    pub(super) to_occurrence_id: Option<String>,
    pub(super) evidence_path: Option<String>,
    pub(super) evidence_range: Option<Value>,
    pub(super) confidence: Option<String>,
    pub(super) call_id: Option<String>,
    pub(super) summary_id: Option<String>,
    pub(super) cfg_block_id: Option<String>,
    pub(super) cfg_element_id: Option<String>,
}

pub(super) fn required_path<'a>(
    artifacts: &'a BTreeMap<String, PathBuf>,
    key: &str,
) -> Result<&'a Path, ProgramGraphError> {
    artifacts
        .get(key)
        .map(PathBuf::as_path)
        .ok_or_else(|| ProgramGraphError::MissingArtifact(key.to_string()))
}
