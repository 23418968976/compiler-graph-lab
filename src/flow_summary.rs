use crate::flow_facts::{
    load_flow_output, CallBindingFact, CallFact, CallResolutionFact, CallWriteEffectFact,
    FlowAnalysisWorld, FlowCollectionStatus, FlowConfidence, FlowEdgeFact, FlowEdgeKind,
    FlowFactDumpOutput, FlowFactError, MethodHierarchyFact, SymbolOccurrenceFact,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct FactOwner {
    path: PathBuf,
    tu_id: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct FunctionSummaryConstraint {
    constraint_id: String,
    summary_id: String,
    function_id: String,
    function_usr: Option<String>,
    tu_id: u64,
    parameter_count: usize,
    return_dependencies: BTreeSet<String>,
    #[serde(default)]
    return_points_to: BTreeSet<String>,
    #[serde(default)]
    return_points_to_unknown: bool,
    #[serde(default)]
    write_effects: Vec<SummaryWriteEffect>,
    calls: Vec<SummaryCallConstraint>,
    unknown: bool,
    path: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SummaryCallConstraint {
    call_id: String,
    callee_usr: Option<String>,
    #[serde(default)]
    candidate_callee_usrs: BTreeSet<String>,
    #[serde(default)]
    dispatch_kind: crate::flow_facts::CallDispatchKind,
    #[serde(default)]
    target_set_complete: bool,
    #[serde(default)]
    resolution_reasons: BTreeSet<String>,
    unresolved: bool,
    argument_dependencies: Vec<BTreeSet<String>>,
    #[serde(default)]
    argument_locations: Vec<BTreeSet<String>>,
    #[serde(default)]
    receiver_dependencies: BTreeSet<String>,
    #[serde(default)]
    receiver_locations: BTreeSet<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct SummaryWriteEffect {
    pub location: String,
    pub dependencies: BTreeSet<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FunctionSummary {
    pub summary_id: String,
    pub function_usr: Option<String>,
    pub parameter_count: usize,
    pub return_dependencies: BTreeSet<String>,
    #[serde(default)]
    pub return_points_to: BTreeSet<String>,
    #[serde(default)]
    pub return_points_to_unknown: bool,
    pub write_effects: Vec<SummaryWriteEffect>,
    pub unknown: bool,
    pub unknown_reasons: BTreeSet<String>,
    pub scc_id: String,
    pub recursive: bool,
    pub iterations: usize,
    pub variant_count: usize,
    pub source_tu_count: usize,
    pub confidence: String,
}

struct SummaryNode {
    key: String,
    summary_id: String,
    function_usr: Option<String>,
    parameter_count: usize,
    return_dependencies: BTreeSet<String>,
    return_points_to: BTreeSet<String>,
    return_points_to_unknown: bool,
    write_dependencies: BTreeMap<String, BTreeSet<String>>,
    calls: BTreeMap<String, SummaryCallConstraint>,
    unknown_reasons: BTreeSet<String>,
    variant_hashes: BTreeSet<String>,
    tu_ids: BTreeSet<u64>,
}

pub(crate) fn solve_flow_summaries(
    output: FlowFactDumpOutput,
) -> Result<FlowFactDumpOutput, FlowFactError> {
    let out_dir = output
        .outputs
        .manifest
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| {
            FlowFactError::InvalidExecutionOptions(
                "flow manifest path has no parent directory".to_string(),
            )
        })?;
    let mut constraints = read_constraints(&output.outputs.function_summary_constraints)?;
    let method_hierarchy = read_jsonl::<MethodHierarchyFact>(&output.outputs.method_hierarchy)?;
    enrich_virtual_calls(
        &mut constraints,
        &method_hierarchy,
        output.manifest.analysis_world,
    );
    let fact_owners = fact_owners(&constraints);
    write_json_atomic(&output.outputs.fact_owners, &fact_owners)?;
    let summaries = solve_constraints(constraints.clone());
    write_jsonl_atomic(&output.outputs.function_summaries, &summaries)?;
    let call_resolutions = solve_call_resolutions(&constraints, &summaries);
    write_jsonl_atomic(&output.outputs.call_resolutions, &call_resolutions)?;
    let (instantiated_edges, call_bindings) = instantiate_return_summaries(&output, &summaries)?;
    let mut manifest = output.manifest;
    manifest.function_summary_count = summaries.len();
    manifest.call_resolution_count = call_resolutions.len();
    manifest.call_binding_count = call_bindings;
    manifest.flow_edge_count += instantiated_edges;
    manifest.def_use_edge_count += instantiated_edges;
    manifest.outputs.function_summaries = output.outputs.function_summaries.clone();
    manifest.outputs.fact_owners = output.outputs.fact_owners.clone();
    manifest.outputs.call_bindings = output.outputs.call_bindings.clone();
    write_json_atomic(&output.outputs.manifest, &manifest)?;
    load_flow_output(&out_dir)
}

fn enrich_virtual_calls(
    constraints: &mut [FunctionSummaryConstraint],
    hierarchy: &[MethodHierarchyFact],
    analysis_world: FlowAnalysisWorld,
) {
    let mut methods = BTreeMap::<String, MethodHierarchyFact>::new();
    let mut overrides = BTreeMap::<String, BTreeSet<String>>::new();
    for fact in hierarchy {
        let entry = methods
            .entry(fact.method_usr.clone())
            .or_insert_with(|| fact.clone());
        entry.is_virtual |= fact.is_virtual;
        entry.is_pure &= fact.is_pure;
        entry.is_final |= fact.is_final;
        entry.has_body |= fact.has_body;
        for base in &fact.overridden_method_usrs {
            overrides
                .entry(base.clone())
                .or_default()
                .insert(fact.method_usr.clone());
        }
    }

    for constraint in constraints {
        for call in &mut constraint.calls {
            if call.dispatch_kind != crate::flow_facts::CallDispatchKind::Virtual {
                continue;
            }
            let roots = call.candidate_callee_usrs.clone();
            let statically_final = roots
                .iter()
                .all(|usr| methods.get(usr).is_some_and(|method| method.is_final));
            let closed = analysis_world == FlowAnalysisWorld::ClosedProgram || statically_final;
            if !closed {
                call.target_set_complete = false;
                call.unresolved = true;
                call.resolution_reasons
                    .insert("open_world_virtual_dispatch".to_string());
                continue;
            }

            let mut worklist = roots.iter().cloned().collect::<Vec<_>>();
            let mut visited = BTreeSet::new();
            while let Some(method) = worklist.pop() {
                if !visited.insert(method.clone()) {
                    continue;
                }
                if let Some(derived) = overrides.get(&method) {
                    worklist.extend(derived.iter().cloned());
                }
            }
            let mut candidates = BTreeSet::new();
            let mut complete = !visited.is_empty();
            for method_usr in visited {
                let Some(method) = methods.get(&method_usr) else {
                    complete = false;
                    continue;
                };
                if method.is_pure {
                    continue;
                }
                if !method.has_body {
                    complete = false;
                    continue;
                }
                candidates.insert(method_usr);
            }
            complete &= !candidates.is_empty();
            call.candidate_callee_usrs = candidates;
            call.target_set_complete = complete;
            call.unresolved = !complete;
            call.callee_usr = (complete && call.candidate_callee_usrs.len() == 1)
                .then(|| call.candidate_callee_usrs.iter().next().unwrap().clone());
            call.resolution_reasons
                .remove("virtual_target_set_not_solved");
            if !complete {
                call.resolution_reasons
                    .insert("incomplete_virtual_target_set".to_string());
            } else {
                call.resolution_reasons
                    .insert("closed_program_override_closure".to_string());
            }
        }
        constraint.unknown = constraint.return_dependencies.contains("unknown")
            || constraint
                .write_effects
                .iter()
                .any(|effect| effect.dependencies.contains("unknown"))
            || constraint.calls.iter().any(|call| call.unresolved);
    }
}

fn fact_owners(constraints: &[FunctionSummaryConstraint]) -> Vec<FactOwner> {
    let mut owners = BTreeMap::<PathBuf, u64>::new();
    for constraint in constraints {
        owners
            .entry(constraint.path.clone())
            .and_modify(|owner| *owner = (*owner).min(constraint.tu_id))
            .or_insert(constraint.tu_id);
    }
    owners
        .into_iter()
        .map(|(path, tu_id)| FactOwner { path, tu_id })
        .collect()
}

fn solve_call_resolutions(
    constraints: &[FunctionSummaryConstraint],
    summaries: &[FunctionSummary],
) -> Vec<CallResolutionFact> {
    let summaries_by_usr = summaries
        .iter()
        .filter_map(|summary| {
            summary
                .function_usr
                .as_ref()
                .map(|usr| (usr.as_str(), summary))
        })
        .collect::<HashMap<_, _>>();
    let mut resolved = BTreeMap::<String, CallResolutionFact>::new();

    for call in constraints
        .iter()
        .flat_map(|constraint| constraint.calls.iter())
    {
        let candidates = call_candidate_usrs(call);
        let mut dependencies = BTreeSet::new();
        let mut points_to = BTreeSet::new();
        let mut points_to_unknown = false;
        let mut summary_ids = BTreeSet::new();
        let mut reasons = call.resolution_reasons.clone();
        let mut complete = call.target_set_complete && !call.unresolved && !candidates.is_empty();
        for candidate in &candidates {
            let Some(summary) = summaries_by_usr.get(candidate) else {
                complete = false;
                reasons.insert("missing_callee_summary".to_string());
                continue;
            };
            summary_ids.insert(summary.summary_id.clone());
            if summary.unknown {
                complete = false;
                reasons.insert("callee_summary_unknown".to_string());
            }
            dependencies.extend(map_callee_dependencies(&summary.return_dependencies, call));
            points_to_unknown |= summary.return_points_to_unknown;
            for target in &summary.return_points_to {
                if let Some(parameter) = parse_pointee_dependency(target) {
                    let Some(locations) = call.argument_locations.get(parameter) else {
                        points_to_unknown = true;
                        continue;
                    };
                    for location in locations {
                        if location == "unknown" {
                            points_to_unknown = true;
                        } else {
                            points_to.insert(location.clone());
                        }
                    }
                } else if target == "unknown" {
                    points_to_unknown = true;
                } else {
                    points_to.insert(target.clone());
                }
            }
        }
        if !complete {
            dependencies.insert("unknown".to_string());
            points_to_unknown = true;
        }

        let entry = resolved
            .entry(call.call_id.clone())
            .or_insert_with(|| CallResolutionFact {
                call_id: call.call_id.clone(),
                dispatch_kind: call.dispatch_kind,
                candidate_callee_usrs: Vec::new(),
                target_set_complete: true,
                resolution_reasons: Vec::new(),
                return_dependencies: Vec::new(),
                return_points_to: Vec::new(),
                return_points_to_unknown: false,
                summary_ids: Vec::new(),
            });
        entry.target_set_complete &= complete;
        entry
            .candidate_callee_usrs
            .extend(candidates.into_iter().map(str::to_string));
        entry.resolution_reasons.extend(reasons.into_iter());
        entry.return_dependencies.extend(dependencies.into_iter());
        entry.return_points_to.extend(points_to.into_iter());
        entry.return_points_to_unknown |= points_to_unknown;
        entry.summary_ids.extend(summary_ids.into_iter());
    }

    for resolution in resolved.values_mut() {
        resolution.candidate_callee_usrs.sort();
        resolution.candidate_callee_usrs.dedup();
        resolution.resolution_reasons.sort();
        resolution.resolution_reasons.dedup();
        resolution.return_dependencies.sort();
        resolution.return_dependencies.dedup();
        resolution.return_points_to.sort();
        resolution.return_points_to.dedup();
        resolution.summary_ids.sort();
        resolution.summary_ids.dedup();
    }
    resolved.into_values().collect()
}

fn instantiate_return_summaries(
    output: &FlowFactDumpOutput,
    summaries: &[FunctionSummary],
) -> Result<(usize, usize), FlowFactError> {
    let summary_by_usr = summaries
        .iter()
        .filter_map(|summary| {
            summary
                .function_usr
                .as_ref()
                .map(|usr| (usr.as_str(), summary))
        })
        .collect::<HashMap<_, _>>();
    let calls = read_jsonl::<CallFact>(&output.outputs.call_facts)?;
    let occurrences = read_jsonl::<SymbolOccurrenceFact>(&output.outputs.symbol_occurrences)?;
    let mut edges = read_jsonl::<FlowEdgeFact>(&output.outputs.flow_edges)?;
    let occurrence_by_id = occurrences
        .iter()
        .map(|occurrence| (occurrence.occurrence_id.as_str(), occurrence))
        .collect::<HashMap<_, _>>();
    let mut edge_ids = edges
        .iter()
        .map(|edge| edge.edge_id.clone())
        .collect::<BTreeSet<_>>();
    let original_edges = edges.clone();
    let mut bindings = Vec::new();
    let mut added = 0usize;

    for call in calls {
        let groups = if call.argument_occurrence_groups.is_empty() {
            call.argument_occurrence_ids
                .iter()
                .cloned()
                .map(|occurrence| vec![occurrence])
                .collect::<Vec<_>>()
        } else {
            call.argument_occurrence_groups.clone()
        };
        let candidate_usrs = call
            .candidate_callee_usrs
            .iter()
            .map(String::as_str)
            .chain(call.callee_usr.as_deref())
            .collect::<BTreeSet<_>>();
        if !call.target_set_complete || candidate_usrs.is_empty() {
            bindings.push(call_binding(
                &call,
                &[],
                groups,
                Vec::new(),
                Vec::new(),
                Some("indirect_or_unresolved_call".to_string()),
            ));
            continue;
        }
        let candidate_summaries = candidate_usrs
            .iter()
            .filter_map(|usr| summary_by_usr.get(*usr).copied())
            .collect::<Vec<_>>();
        if candidate_summaries.len() != candidate_usrs.len() {
            bindings.push(call_binding(
                &call,
                &candidate_summaries,
                groups,
                Vec::new(),
                Vec::new(),
                Some("missing_callee_summary".to_string()),
            ));
            continue;
        }
        let existing_summary_edge_ids = original_edges
            .iter()
            .filter(|edge| {
                edge.confidence == FlowConfidence::InterproceduralSummary
                    && edge.cfg_element_id == call.cfg_element_id
                    && edge.tu_id == call.tu_id
            })
            .map(|edge| edge.edge_id.clone())
            .collect::<Vec<_>>();
        if candidate_summaries.iter().any(|summary| summary.unknown) {
            bindings.push(call_binding(
                &call,
                &candidate_summaries,
                groups,
                Vec::new(),
                Vec::new(),
                Some("summary_unknown".to_string()),
            ));
            continue;
        }
        let mut selected_sources = candidate_summaries
            .iter()
            .flat_map(|summary| summary.return_dependencies.iter())
            .filter_map(|dependency| parse_parameter_dependency(dependency))
            .filter_map(|index| groups.get(index))
            .flatten()
            .cloned()
            .collect::<BTreeSet<_>>();
        if call.dispatch_kind == crate::flow_facts::CallDispatchKind::Virtual {
            selected_sources.extend(call.receiver_occurrence_ids.iter().cloned());
        }
        if selected_sources.is_empty() {
            let fallback = candidate_summaries
                .iter()
                .any(|summary| !summary.return_dependencies.is_empty())
                .then(|| "return_has_no_parameter_dependency".to_string());
            bindings.push(call_binding(
                &call,
                &candidate_summaries,
                groups,
                Vec::new(),
                existing_summary_edge_ids,
                fallback,
            ));
            continue;
        }
        let result_occurrence_ids = call
            .result_occurrence_id
            .iter()
            .filter(|id| occurrence_by_id.contains_key(id.as_str()))
            .cloned()
            .collect::<Vec<_>>();
        let mut instantiated_edge_ids = existing_summary_edge_ids;

        for source_id in &selected_sources {
            if !occurrence_by_id.contains_key(source_id.as_str()) {
                continue;
            }
            for target_id in &result_occurrence_ids {
                let edge_id = summary_edge_id(&call.call_id, source_id, target_id);
                if !edge_ids.insert(edge_id.clone()) {
                    continue;
                }
                instantiated_edge_ids.push(edge_id.clone());
                edges.push(FlowEdgeFact {
                    edge_id,
                    tu_id: call.tu_id,
                    kind: FlowEdgeKind::DefUse,
                    from_occurrence_id: source_id.clone(),
                    to_occurrence_id: target_id.clone(),
                    evidence_path: call.path.clone(),
                    evidence_relative_path: call.relative_path.clone(),
                    evidence_range: call.range.clone(),
                    confidence: FlowConfidence::InterproceduralSummary,
                    call_id: Some(call.call_id.clone()),
                    summary_id: (candidate_summaries.len() == 1)
                        .then(|| candidate_summaries[0].summary_id.clone()),
                    cfg_block_id: call.cfg_block_id.clone(),
                    cfg_element_id: call.cfg_element_id.clone(),
                    collector: "clang_tooling_true_cfg_v1".to_string(),
                    collection_status: FlowCollectionStatus::Collected,
                });
                added += 1;
            }
        }
        bindings.push(call_binding(
            &call,
            &candidate_summaries,
            groups,
            result_occurrence_ids,
            instantiated_edge_ids,
            None,
        ));
    }

    if added > 0 {
        write_jsonl_atomic(&output.outputs.flow_edges, &edges)?;
    }
    write_jsonl_atomic(&output.outputs.call_bindings, &bindings)?;
    Ok((added, bindings.len()))
}

fn call_binding(
    call: &CallFact,
    summaries: &[&FunctionSummary],
    argument_occurrence_groups: Vec<Vec<String>>,
    result_occurrence_ids: Vec<String>,
    instantiated_edge_ids: Vec<String>,
    fallback_reason: Option<String>,
) -> CallBindingFact {
    let summary_ids = summaries
        .iter()
        .map(|summary| summary.summary_id.clone())
        .collect::<BTreeSet<_>>();
    let return_dependencies = summaries
        .iter()
        .flat_map(|summary| summary.return_dependencies.iter().cloned())
        .collect::<BTreeSet<_>>();
    let return_points_to = summaries
        .iter()
        .flat_map(|summary| summary.return_points_to.iter().cloned())
        .collect::<BTreeSet<_>>();
    let return_points_to_unknown = summaries
        .iter()
        .any(|summary| summary.return_points_to_unknown);
    let mut writes = BTreeMap::<String, BTreeSet<String>>::new();
    for effect in summaries.iter().flat_map(|summary| &summary.write_effects) {
        writes
            .entry(effect.location.clone())
            .or_default()
            .extend(effect.dependencies.iter().cloned());
    }
    let fallback_reason = fallback_reason.or_else(|| {
        (result_occurrence_ids.is_empty() && !return_dependencies.is_empty())
            .then(|| "return_result_not_stored".to_string())
    });
    let summary_id = (summary_ids.len() == 1).then(|| summary_ids.iter().next().unwrap().clone());
    let binding_id = {
        let digest = Sha256::digest(format!(
            "{}\0{}",
            call.call_id,
            summary_ids.iter().cloned().collect::<Vec<_>>().join("\0")
        ));
        format!("call_binding:{digest:x}")
    };
    CallBindingFact {
        binding_id,
        call_id: call.call_id.clone(),
        tu_id: call.tu_id,
        callee_usr: call.callee_usr.clone(),
        summary_id,
        dispatch_kind: call.dispatch_kind,
        candidate_callee_usrs: call.candidate_callee_usrs.clone(),
        target_set_complete: call.target_set_complete,
        resolution_reasons: call.resolution_reasons.clone(),
        summary_ids: summary_ids.into_iter().collect(),
        argument_occurrence_groups,
        receiver_occurrence_ids: call.receiver_occurrence_ids.clone(),
        return_dependencies: return_dependencies.into_iter().collect(),
        return_points_to: return_points_to.into_iter().collect(),
        return_points_to_unknown,
        write_effects: writes
            .into_iter()
            .map(|(location, dependencies)| CallWriteEffectFact {
                location,
                dependencies: dependencies.into_iter().collect(),
            })
            .collect(),
        result_occurrence_ids,
        instantiated_edge_ids,
        path: call.path.clone(),
        relative_path: call.relative_path.clone(),
        range: call.range.clone(),
        confidence: if fallback_reason.is_some() {
            FlowConfidence::ConservativeUnknown
        } else {
            FlowConfidence::InterproceduralSummary
        },
        fallback_reason,
        cfg_block_id: call.cfg_block_id.clone(),
        cfg_element_id: call.cfg_element_id.clone(),
        collector: "clang_tooling_true_cfg_v1".to_string(),
        collection_status: FlowCollectionStatus::Collected,
    }
}

fn summary_edge_id(call_id: &str, source_id: &str, target_id: &str) -> String {
    let digest = Sha256::digest(format!("{call_id}\0{source_id}\0{target_id}"));
    format!("flow_edge:{digest:x}")
}

fn read_jsonl<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<Vec<T>, FlowFactError> {
    let file = File::open(path).map_err(|source| FlowFactError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut values = Vec::new();
    for line in BufReader::new(file).lines() {
        let line = line.map_err(|source| FlowFactError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        if line.trim().is_empty() {
            continue;
        }
        values.push(
            serde_json::from_str(&line).map_err(|source| FlowFactError::Json {
                path: path.to_path_buf(),
                source,
            })?,
        );
    }
    Ok(values)
}

fn read_constraints(path: &Path) -> Result<Vec<FunctionSummaryConstraint>, FlowFactError> {
    let file = File::open(path).map_err(|source| FlowFactError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut constraints = Vec::new();
    for line in BufReader::new(file).lines() {
        let line = line.map_err(|source| FlowFactError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        if line.trim().is_empty() {
            continue;
        }
        constraints.push(
            serde_json::from_str(&line).map_err(|source| FlowFactError::Json {
                path: path.to_path_buf(),
                source,
            })?,
        );
    }
    Ok(constraints)
}

fn solve_constraints(constraints: Vec<FunctionSummaryConstraint>) -> Vec<FunctionSummary> {
    let mut nodes_by_key = BTreeMap::<String, SummaryNode>::new();
    for constraint in constraints {
        let key = constraint
            .function_usr
            .as_ref()
            .map(|usr| format!("usr:{usr}"))
            .unwrap_or_else(|| format!("summary:{}", constraint.summary_id));
        let variant_hash = constraint_hash(&constraint);
        let node = nodes_by_key
            .entry(key.clone())
            .or_insert_with(|| SummaryNode {
                key,
                summary_id: constraint.summary_id.clone(),
                function_usr: constraint.function_usr.clone(),
                parameter_count: constraint.parameter_count,
                return_dependencies: BTreeSet::new(),
                return_points_to: BTreeSet::new(),
                return_points_to_unknown: false,
                write_dependencies: BTreeMap::new(),
                calls: BTreeMap::new(),
                unknown_reasons: BTreeSet::new(),
                variant_hashes: BTreeSet::new(),
                tu_ids: BTreeSet::new(),
            });
        node.parameter_count = node.parameter_count.max(constraint.parameter_count);
        node.return_dependencies
            .extend(constraint.return_dependencies);
        node.return_points_to.extend(constraint.return_points_to);
        node.return_points_to_unknown |= constraint.return_points_to_unknown;
        for effect in constraint.write_effects {
            node.write_dependencies
                .entry(effect.location)
                .or_default()
                .extend(effect.dependencies);
        }
        node.variant_hashes.insert(variant_hash);
        node.tu_ids.insert(constraint.tu_id);
        if constraint.unknown {
            node.unknown_reasons
                .insert("local_constraint_unknown".to_string());
        }
        for call in constraint.calls {
            let target = node
                .calls
                .entry(call.call_id.clone())
                .or_insert_with(|| call.clone());
            target.unresolved |= call.unresolved;
            target.target_set_complete &= call.target_set_complete;
            target
                .candidate_callee_usrs
                .extend(call.candidate_callee_usrs.iter().cloned());
            target
                .resolution_reasons
                .extend(call.resolution_reasons.iter().cloned());
            target
                .receiver_dependencies
                .extend(call.receiver_dependencies.iter().cloned());
            target
                .receiver_locations
                .extend(call.receiver_locations.iter().cloned());
            if target.callee_usr.is_none() {
                target.callee_usr = call.callee_usr.clone();
            }
            if target.argument_dependencies.len() < call.argument_dependencies.len() {
                target
                    .argument_dependencies
                    .resize_with(call.argument_dependencies.len(), BTreeSet::new);
            }
            if target.argument_locations.len() < call.argument_locations.len() {
                target
                    .argument_locations
                    .resize_with(call.argument_locations.len(), BTreeSet::new);
            }
            for (index, dependencies) in call.argument_dependencies.into_iter().enumerate() {
                target.argument_dependencies[index].extend(dependencies);
            }
            for (index, locations) in call.argument_locations.into_iter().enumerate() {
                target.argument_locations[index].extend(locations);
            }
        }
    }

    let nodes = nodes_by_key.into_values().collect::<Vec<_>>();
    let index_by_usr = nodes
        .iter()
        .enumerate()
        .filter_map(|(index, node)| node.function_usr.as_ref().map(|usr| (usr.clone(), index)))
        .collect::<HashMap<_, _>>();
    let adjacency = nodes
        .iter()
        .map(|node| {
            node.calls
                .values()
                .flat_map(call_candidate_usrs)
                .filter_map(|usr| index_by_usr.get(usr).copied())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();
    let components = tarjan_scc(&adjacency);
    let mut solved_dependencies = vec![BTreeSet::<String>::new(); nodes.len()];
    let mut solved_points_to = nodes
        .iter()
        .map(|node| node.return_points_to.clone())
        .collect::<Vec<_>>();
    let mut solved_points_to_unknown = nodes
        .iter()
        .map(|node| node.return_points_to_unknown)
        .collect::<Vec<_>>();
    let mut solved_writes = nodes
        .iter()
        .map(|node| node.write_dependencies.clone())
        .collect::<Vec<_>>();
    let mut iterations_by_node = vec![0usize; nodes.len()];
    let mut recursive_by_node = vec![false; nodes.len()];
    let mut scc_id_by_node = vec![String::new(); nodes.len()];
    let mut widened = BTreeSet::<usize>::new();

    for component in &components {
        let recursive = component.len() > 1
            || component
                .first()
                .is_some_and(|index| adjacency[*index].contains(index));
        let scc_id = component_id(component, &nodes);
        for index in component {
            recursive_by_node[*index] = recursive;
            scc_id_by_node[*index] = scc_id.clone();
        }
        let iteration_limit = (component.len() * 32).max(64);
        let mut iterations = 0;
        loop {
            iterations += 1;
            let mut changed = false;
            for index in component {
                let expanded = expand_node(*index, &nodes, &index_by_usr, &solved_dependencies);
                if expanded != solved_dependencies[*index] {
                    solved_dependencies[*index] = expanded;
                    changed = true;
                }
                let (expanded_points_to, points_to_unknown) = expand_points_to(
                    *index,
                    &nodes,
                    &index_by_usr,
                    &solved_points_to,
                    &solved_points_to_unknown,
                );
                if expanded_points_to != solved_points_to[*index]
                    || points_to_unknown != solved_points_to_unknown[*index]
                {
                    solved_points_to[*index] = expanded_points_to;
                    solved_points_to_unknown[*index] = points_to_unknown;
                    changed = true;
                }
                let expanded_writes = expand_write_effects(
                    *index,
                    &nodes,
                    &index_by_usr,
                    &solved_dependencies,
                    &solved_writes,
                );
                if expanded_writes != solved_writes[*index] {
                    solved_writes[*index] = expanded_writes;
                    changed = true;
                }
                iterations_by_node[*index] = iterations;
            }
            if !changed {
                break;
            }
            if iterations >= iteration_limit {
                for index in component {
                    solved_dependencies[*index].clear();
                    solved_dependencies[*index].insert("unknown".to_string());
                    solved_points_to[*index].clear();
                    solved_points_to_unknown[*index] = true;
                    for dependencies in solved_writes[*index].values_mut() {
                        dependencies.clear();
                        dependencies.insert("unknown".to_string());
                    }
                    widened.insert(*index);
                }
                break;
            }
        }
    }

    let mut summaries = nodes
        .iter()
        .enumerate()
        .map(|(index, node)| {
            let mut unknown_reasons = node.unknown_reasons.clone();
            if node.variant_hashes.len() > 1 {
                unknown_reasons.insert("odr_or_configuration_variant".to_string());
            }
            if widened.contains(&index) {
                unknown_reasons.insert("scc_iteration_widening".to_string());
            }
            if solved_dependencies[index].contains("unknown") {
                unknown_reasons.insert("unknown_dependency".to_string());
            }
            if solved_writes[index]
                .values()
                .any(|dependencies| dependencies.contains("unknown"))
            {
                unknown_reasons.insert("unknown_write_effect".to_string());
            }
            FunctionSummary {
                summary_id: node.summary_id.clone(),
                function_usr: node.function_usr.clone(),
                parameter_count: node.parameter_count,
                return_dependencies: solved_dependencies[index].clone(),
                return_points_to: solved_points_to[index].clone(),
                return_points_to_unknown: solved_points_to_unknown[index],
                write_effects: solved_writes[index]
                    .iter()
                    .map(|(location, dependencies)| SummaryWriteEffect {
                        location: location.clone(),
                        dependencies: dependencies.clone(),
                    })
                    .collect(),
                unknown: !unknown_reasons.is_empty(),
                unknown_reasons,
                scc_id: scc_id_by_node[index].clone(),
                recursive: recursive_by_node[index],
                iterations: iterations_by_node[index],
                variant_count: node.variant_hashes.len(),
                source_tu_count: node.tu_ids.len(),
                confidence: "cfg_interprocedural_summary".to_string(),
            }
        })
        .collect::<Vec<_>>();
    summaries.sort_by(|left, right| {
        left.function_usr
            .cmp(&right.function_usr)
            .then_with(|| left.summary_id.cmp(&right.summary_id))
    });
    summaries
}

fn call_candidate_usrs(call: &SummaryCallConstraint) -> BTreeSet<&str> {
    let mut candidates = call
        .candidate_callee_usrs
        .iter()
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    if let Some(callee_usr) = call.callee_usr.as_deref() {
        candidates.insert(callee_usr);
    }
    candidates
}

fn expand_node(
    index: usize,
    nodes: &[SummaryNode],
    index_by_usr: &HashMap<String, usize>,
    solved: &[BTreeSet<String>],
) -> BTreeSet<String> {
    let node = &nodes[index];
    let mut expanded = BTreeSet::new();
    for dependency in &node.return_dependencies {
        let Some(call_id) = dependency.strip_prefix("call_return:") else {
            expanded.insert(dependency.clone());
            continue;
        };
        let Some(call) = node.calls.get(call_id) else {
            expanded.insert("unknown".to_string());
            continue;
        };
        let candidates = call_candidate_usrs(call);
        if call.dispatch_kind == crate::flow_facts::CallDispatchKind::Virtual {
            expanded.extend(call.receiver_dependencies.iter().cloned());
        }
        if call.unresolved || !call.target_set_complete {
            expanded.insert("unknown".to_string());
        }
        if candidates.is_empty() {
            expanded.insert("unknown".to_string());
            continue;
        }
        for callee_usr in candidates {
            let Some(callee_index) = index_by_usr.get(callee_usr).copied() else {
                expanded.insert("unknown".to_string());
                continue;
            };
            for callee_dependency in &solved[callee_index] {
                if let Some(parameter) = parse_parameter_dependency(callee_dependency) {
                    if let Some(arguments) = call.argument_dependencies.get(parameter) {
                        expanded.extend(arguments.iter().cloned());
                    } else {
                        expanded.insert("unknown".to_string());
                    }
                } else if callee_dependency == "receiver" {
                    expanded.extend(call.receiver_dependencies.iter().cloned());
                } else {
                    expanded.insert(callee_dependency.clone());
                }
            }
        }
    }
    expanded
}

fn expand_points_to(
    index: usize,
    nodes: &[SummaryNode],
    index_by_usr: &HashMap<String, usize>,
    solved: &[BTreeSet<String>],
    solved_unknown: &[bool],
) -> (BTreeSet<String>, bool) {
    let node = &nodes[index];
    let mut expanded = BTreeSet::new();
    let mut unknown = node.return_points_to_unknown;
    for target in &node.return_points_to {
        let Some(call_id) = target.strip_prefix("call_points_to:") else {
            if target == "unknown" {
                unknown = true;
            } else {
                expanded.insert(target.clone());
            }
            continue;
        };
        let Some(call) = node.calls.get(call_id) else {
            unknown = true;
            continue;
        };
        let candidates = call_candidate_usrs(call);
        if call.unresolved || !call.target_set_complete || candidates.is_empty() {
            unknown = true;
        }
        for callee_usr in candidates {
            let Some(callee_index) = index_by_usr.get(callee_usr).copied() else {
                unknown = true;
                continue;
            };
            unknown |= solved_unknown[callee_index];
            for callee_target in &solved[callee_index] {
                if let Some(parameter) = parse_pointee_dependency(callee_target) {
                    let Some(locations) = call.argument_locations.get(parameter) else {
                        unknown = true;
                        continue;
                    };
                    for location in locations {
                        if location == "unknown" {
                            unknown = true;
                        } else {
                            expanded.insert(location.clone());
                        }
                    }
                } else if callee_target == "unknown" {
                    unknown = true;
                } else {
                    expanded.insert(callee_target.clone());
                }
            }
        }
    }
    (expanded, unknown)
}

fn expand_write_effects(
    index: usize,
    nodes: &[SummaryNode],
    index_by_usr: &HashMap<String, usize>,
    solved_returns: &[BTreeSet<String>],
    solved_writes: &[BTreeMap<String, BTreeSet<String>>],
) -> BTreeMap<String, BTreeSet<String>> {
    let node = &nodes[index];
    let mut expanded = node
        .write_dependencies
        .iter()
        .map(|(location, dependencies)| {
            (
                location.clone(),
                expand_dependency_tokens(dependencies, node, index_by_usr, solved_returns),
            )
        })
        .collect::<BTreeMap<_, _>>();

    for call in node.calls.values() {
        for callee_usr in call_candidate_usrs(call) {
            let Some(callee_index) = index_by_usr.get(callee_usr).copied() else {
                continue;
            };
            for (callee_location, callee_dependencies) in &solved_writes[callee_index] {
                let locations = if callee_location == "receiver_pointee" {
                    if call.receiver_locations.is_empty() {
                        BTreeSet::from(["unknown".to_string()])
                    } else {
                        call.receiver_locations.clone()
                    }
                } else if let Some(parameter) = parse_pointee_dependency(callee_location) {
                    call.argument_locations
                        .get(parameter)
                        .cloned()
                        .unwrap_or_else(|| BTreeSet::from(["unknown".to_string()]))
                } else {
                    BTreeSet::from([callee_location.clone()])
                };
                let dependencies = map_callee_dependencies(callee_dependencies, call);
                for location in locations {
                    if location.starts_with("param_pointee:")
                        || location.starts_with("global:")
                        || location == "receiver_pointee"
                    {
                        expanded
                            .entry(location)
                            .or_default()
                            .extend(dependencies.iter().cloned());
                    }
                }
            }
        }
    }
    expanded
}

fn expand_dependency_tokens(
    dependencies: &BTreeSet<String>,
    node: &SummaryNode,
    index_by_usr: &HashMap<String, usize>,
    solved_returns: &[BTreeSet<String>],
) -> BTreeSet<String> {
    let mut expanded = BTreeSet::new();
    for dependency in dependencies {
        let Some(call_id) = dependency.strip_prefix("call_return:") else {
            expanded.insert(dependency.clone());
            continue;
        };
        let Some(call) = node.calls.get(call_id) else {
            expanded.insert("unknown".to_string());
            continue;
        };
        let candidates = call_candidate_usrs(call);
        if call.dispatch_kind == crate::flow_facts::CallDispatchKind::Virtual {
            expanded.extend(call.receiver_dependencies.iter().cloned());
        }
        if call.unresolved || !call.target_set_complete || candidates.is_empty() {
            expanded.insert("unknown".to_string());
        }
        for callee_usr in candidates {
            let Some(callee_index) = index_by_usr.get(callee_usr).copied() else {
                expanded.insert("unknown".to_string());
                continue;
            };
            expanded.extend(map_callee_dependencies(&solved_returns[callee_index], call));
        }
    }
    expanded
}

fn map_callee_dependencies(
    dependencies: &BTreeSet<String>,
    call: &SummaryCallConstraint,
) -> BTreeSet<String> {
    let mut mapped = BTreeSet::new();
    for dependency in dependencies {
        if let Some(parameter) = parse_parameter_dependency(dependency) {
            if let Some(arguments) = call.argument_dependencies.get(parameter) {
                mapped.extend(arguments.iter().cloned());
            } else {
                mapped.insert("unknown".to_string());
            }
        } else if dependency == "receiver" {
            mapped.extend(call.receiver_dependencies.iter().cloned());
        } else {
            mapped.insert(dependency.clone());
        }
    }
    mapped
}

fn parse_pointee_dependency(value: &str) -> Option<usize> {
    value.strip_prefix("param_pointee:")?.parse().ok()
}

fn parse_parameter_dependency(value: &str) -> Option<usize> {
    value.strip_prefix("param:")?.parse().ok()
}

fn constraint_hash(constraint: &FunctionSummaryConstraint) -> String {
    let calls = constraint
        .calls
        .iter()
        .map(|call| (call.call_id.as_str(), semantic_call_key(call)))
        .collect::<HashMap<_, _>>();
    let normalized_returns = constraint
        .return_dependencies
        .iter()
        .map(|dependency| {
            dependency
                .strip_prefix("call_return:")
                .and_then(|call_id| calls.get(call_id))
                .map(|call| format!("call_return:{call}"))
                .unwrap_or_else(|| dependency.clone())
        })
        .collect::<BTreeSet<_>>();
    let normalized_calls = calls.into_values().collect::<BTreeSet<_>>();
    let bytes = serde_json::to_vec(&(
        constraint.parameter_count,
        normalized_returns,
        &constraint.write_effects,
        normalized_calls,
        constraint.unknown,
    ))
    .unwrap();
    format!("{:x}", Sha256::digest(bytes))
}

fn semantic_call_key(call: &SummaryCallConstraint) -> String {
    serde_json::to_string(&(
        &call.callee_usr,
        call.unresolved,
        &call.argument_dependencies,
        &call.argument_locations,
    ))
    .unwrap()
}

fn component_id(component: &[usize], nodes: &[SummaryNode]) -> String {
    let mut keys = component
        .iter()
        .map(|index| nodes[*index].key.as_str())
        .collect::<Vec<_>>();
    keys.sort_unstable();
    let mut hasher = Sha256::new();
    for key in keys {
        hasher.update((key.len() as u64).to_be_bytes());
        hasher.update(key.as_bytes());
    }
    format!("scc:{:x}", hasher.finalize())
}

fn tarjan_scc(adjacency: &[Vec<usize>]) -> Vec<Vec<usize>> {
    struct Tarjan<'a> {
        adjacency: &'a [Vec<usize>],
        next_index: usize,
        indices: Vec<Option<usize>>,
        lowlinks: Vec<usize>,
        stack: Vec<usize>,
        on_stack: Vec<bool>,
        components: Vec<Vec<usize>>,
    }

    impl Tarjan<'_> {
        fn visit(&mut self, node: usize) {
            let index = self.next_index;
            self.next_index += 1;
            self.indices[node] = Some(index);
            self.lowlinks[node] = index;
            self.stack.push(node);
            self.on_stack[node] = true;
            for successor in &self.adjacency[node] {
                if self.indices[*successor].is_none() {
                    self.visit(*successor);
                    self.lowlinks[node] = self.lowlinks[node].min(self.lowlinks[*successor]);
                } else if self.on_stack[*successor] {
                    self.lowlinks[node] =
                        self.lowlinks[node].min(self.indices[*successor].unwrap());
                }
            }
            if self.lowlinks[node] == index {
                let mut component = Vec::new();
                loop {
                    let member = self.stack.pop().unwrap();
                    self.on_stack[member] = false;
                    component.push(member);
                    if member == node {
                        break;
                    }
                }
                component.sort_unstable();
                self.components.push(component);
            }
        }
    }

    let count = adjacency.len();
    let mut tarjan = Tarjan {
        adjacency,
        next_index: 0,
        indices: vec![None; count],
        lowlinks: vec![0; count],
        stack: Vec::new(),
        on_stack: vec![false; count],
        components: Vec::new(),
    };
    for node in 0..count {
        if tarjan.indices[node].is_none() {
            tarjan.visit(node);
        }
    }
    tarjan.components
}

fn write_jsonl_atomic<T: Serialize>(path: &Path, values: &[T]) -> Result<(), FlowFactError> {
    let temporary = path.with_extension("jsonl.tmp");
    let mut writer =
        BufWriter::new(
            File::create(&temporary).map_err(|source| FlowFactError::Io {
                path: temporary.clone(),
                source,
            })?,
        );
    for value in values {
        serde_json::to_writer(&mut writer, value).map_err(|source| FlowFactError::Json {
            path: temporary.clone(),
            source,
        })?;
        writer
            .write_all(b"\n")
            .map_err(|source| FlowFactError::Io {
                path: temporary.clone(),
                source,
            })?;
    }
    writer.flush().map_err(|source| FlowFactError::Io {
        path: temporary.clone(),
        source,
    })?;
    replace_file(&temporary, path)
}

fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> Result<(), FlowFactError> {
    let temporary = path.with_extension("json.tmp");
    let bytes = serde_json::to_vec_pretty(value).map_err(|source| FlowFactError::Json {
        path: temporary.clone(),
        source,
    })?;
    fs::write(&temporary, bytes).map_err(|source| FlowFactError::Io {
        path: temporary.clone(),
        source,
    })?;
    replace_file(&temporary, path)
}

fn replace_file(source: &Path, destination: &Path) -> Result<(), FlowFactError> {
    if destination.is_file() {
        fs::remove_file(destination).map_err(|source| FlowFactError::Io {
            path: destination.to_path_buf(),
            source,
        })?;
    }
    fs::rename(source, destination).map_err(|source| FlowFactError::Io {
        path: destination.to_path_buf(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn constraint(
        summary_id: &str,
        usr: &str,
        returns: &[&str],
        calls: Vec<SummaryCallConstraint>,
    ) -> FunctionSummaryConstraint {
        FunctionSummaryConstraint {
            constraint_id: format!("constraint:{summary_id}"),
            summary_id: summary_id.to_string(),
            function_id: format!("function:{summary_id}"),
            function_usr: Some(usr.to_string()),
            tu_id: 1,
            parameter_count: 2,
            return_dependencies: returns.iter().map(|value| value.to_string()).collect(),
            return_points_to: BTreeSet::new(),
            return_points_to_unknown: false,
            write_effects: Vec::new(),
            calls,
            unknown: false,
            path: PathBuf::from("test.cc"),
        }
    }

    fn call(id: &str, callee: &str, arguments: &[&[&str]]) -> SummaryCallConstraint {
        SummaryCallConstraint {
            call_id: id.to_string(),
            callee_usr: Some(callee.to_string()),
            candidate_callee_usrs: BTreeSet::from([callee.to_string()]),
            dispatch_kind: crate::flow_facts::CallDispatchKind::Direct,
            target_set_complete: true,
            resolution_reasons: BTreeSet::new(),
            unresolved: false,
            argument_dependencies: arguments
                .iter()
                .map(|values| values.iter().map(|value| value.to_string()).collect())
                .collect(),
            argument_locations: Vec::new(),
            receiver_dependencies: BTreeSet::new(),
            receiver_locations: BTreeSet::new(),
        }
    }

    fn call_with_locations(
        id: &str,
        callee: &str,
        arguments: &[&[&str]],
        locations: &[&[&str]],
    ) -> SummaryCallConstraint {
        let mut call = call(id, callee, arguments);
        call.argument_locations = locations
            .iter()
            .map(|values| values.iter().map(|value| value.to_string()).collect())
            .collect();
        call
    }

    fn virtual_call(id: &str) -> SummaryCallConstraint {
        let mut call = call(id, "usr:base", &[&["param:1"]]);
        call.callee_usr = None;
        call.dispatch_kind = crate::flow_facts::CallDispatchKind::Virtual;
        call.target_set_complete = false;
        call.unresolved = true;
        call.receiver_dependencies = BTreeSet::from(["param:0".to_string()]);
        call.resolution_reasons
            .insert("virtual_target_set_not_solved".to_string());
        call
    }

    fn method(usr: &str, overrides: &[&str], is_pure: bool, has_body: bool) -> MethodHierarchyFact {
        MethodHierarchyFact {
            method_usr: usr.to_string(),
            record_usr: format!("record:{usr}"),
            overridden_method_usrs: overrides.iter().map(|value| value.to_string()).collect(),
            is_virtual: true,
            is_pure,
            is_final: false,
            has_body,
        }
    }

    #[test]
    fn fact_owner_selects_stable_minimum_tu_per_source_path() {
        let mut first = constraint("first", "usr:first", &[], vec![]);
        first.path = PathBuf::from("shared.h");
        first.tu_id = 9;
        let mut second = constraint("second", "usr:second", &[], vec![]);
        second.path = PathBuf::from("shared.h");
        second.tu_id = 3;
        let mut third = constraint("third", "usr:third", &[], vec![]);
        third.path = PathBuf::from("other.cc");
        third.tu_id = 7;

        assert_eq!(
            fact_owners(&[first, second, third]),
            vec![
                FactOwner {
                    path: PathBuf::from("other.cc"),
                    tu_id: 7,
                },
                FactOwner {
                    path: PathBuf::from("shared.h"),
                    tu_id: 3,
                },
            ]
        );
    }

    #[test]
    fn direct_call_maps_callee_parameter_to_actual_dependency() {
        let summaries = solve_constraints(vec![
            constraint("identity", "usr:identity", &["param:0"], vec![]),
            constraint(
                "wrapper",
                "usr:wrapper",
                &["call_return:c1"],
                vec![call("c1", "usr:identity", &[&["param:1"]])],
            ),
        ]);
        let wrapper = summaries
            .iter()
            .find(|summary| summary.function_usr.as_deref() == Some("usr:wrapper"))
            .unwrap();
        assert_eq!(
            wrapper.return_dependencies,
            BTreeSet::from(["param:1".to_string()])
        );
        assert!(!wrapper.unknown);
    }

    #[test]
    fn mutual_recursion_converges_inside_one_scc() {
        let summaries = solve_constraints(vec![
            constraint(
                "left",
                "usr:left",
                &["param:0", "call_return:left_to_right"],
                vec![call("left_to_right", "usr:right", &[&["param:0"]])],
            ),
            constraint(
                "right",
                "usr:right",
                &["call_return:right_to_left"],
                vec![call("right_to_left", "usr:left", &[&["param:0"]])],
            ),
        ]);
        assert!(summaries.iter().all(|summary| summary.recursive));
        assert_eq!(summaries[0].scc_id, summaries[1].scc_id);
        assert!(summaries
            .iter()
            .all(|summary| summary.return_dependencies.contains("param:0")));
    }

    #[test]
    fn closed_program_virtual_call_joins_receiver_and_override_dependencies() {
        let mut constraints = vec![
            constraint("base", "usr:base", &["param:0"], vec![]),
            constraint("derived", "usr:derived", &["param:0"], vec![]),
            constraint(
                "wrapper",
                "usr:wrapper",
                &["call_return:c1"],
                vec![virtual_call("c1")],
            ),
        ];
        constraints[2].unknown = true;
        enrich_virtual_calls(
            &mut constraints,
            &[
                method("usr:base", &[], false, true),
                method("usr:derived", &["usr:base"], false, true),
            ],
            FlowAnalysisWorld::ClosedProgram,
        );
        let summaries = solve_constraints(constraints);
        let wrapper = summaries
            .iter()
            .find(|summary| summary.function_usr.as_deref() == Some("usr:wrapper"))
            .unwrap();
        assert_eq!(
            wrapper.return_dependencies,
            BTreeSet::from(["param:0".to_string(), "param:1".to_string()])
        );
        assert!(!wrapper.unknown);
    }

    #[test]
    fn open_world_virtual_call_keeps_known_dependencies_and_unknown() {
        let mut constraints = vec![
            constraint("base", "usr:base", &["param:0"], vec![]),
            constraint(
                "wrapper",
                "usr:wrapper",
                &["call_return:c1"],
                vec![virtual_call("c1")],
            ),
        ];
        constraints[1].unknown = true;
        enrich_virtual_calls(
            &mut constraints,
            &[method("usr:base", &[], false, true)],
            FlowAnalysisWorld::OpenWorld,
        );
        let summaries = solve_constraints(constraints);
        let wrapper = summaries
            .iter()
            .find(|summary| summary.function_usr.as_deref() == Some("usr:wrapper"))
            .unwrap();
        assert!(wrapper.return_dependencies.contains("param:0"));
        assert!(wrapper.return_dependencies.contains("param:1"));
        assert!(wrapper.return_dependencies.contains("unknown"));
        assert!(wrapper.unknown);
    }

    #[test]
    fn returned_pointer_points_to_maps_through_call_locations() {
        let mut identity = constraint("identity", "usr:identity", &["param:0"], vec![]);
        identity
            .return_points_to
            .insert("param_pointee:0".to_string());
        let mut wrapper_call = call_with_locations(
            "c1",
            "usr:identity",
            &[&["param:1"]],
            &[&["param_pointee:1"]],
        );
        wrapper_call.argument_dependencies = vec![BTreeSet::from(["param:1".to_string()])];
        let mut wrapper = constraint(
            "wrapper",
            "usr:wrapper",
            &["call_return:c1"],
            vec![wrapper_call],
        );
        wrapper
            .return_points_to
            .insert("call_points_to:c1".to_string());

        let summaries = solve_constraints(vec![identity, wrapper]);
        let wrapper = summaries
            .iter()
            .find(|summary| summary.function_usr.as_deref() == Some("usr:wrapper"))
            .unwrap();
        assert_eq!(
            wrapper.return_points_to,
            BTreeSet::from(["param_pointee:1".to_string()])
        );
        assert!(!wrapper.return_points_to_unknown);
    }

    #[test]
    fn incomplete_pointer_return_preserves_known_target_and_unknown_bit() {
        let mut identity = constraint("identity", "usr:identity", &["param:0"], vec![]);
        identity
            .return_points_to
            .insert("param_pointee:0".to_string());
        let mut indirect = call_with_locations(
            "c1",
            "usr:identity",
            &[&["param:0"]],
            &[&["param_pointee:0"]],
        );
        indirect.callee_usr = None;
        indirect.target_set_complete = false;
        indirect.unresolved = true;
        let mut wrapper = constraint(
            "wrapper",
            "usr:wrapper",
            &["call_return:c1"],
            vec![indirect],
        );
        wrapper
            .return_points_to
            .insert("call_points_to:c1".to_string());

        let summaries = solve_constraints(vec![identity, wrapper]);
        let wrapper = summaries
            .iter()
            .find(|summary| summary.function_usr.as_deref() == Some("usr:wrapper"))
            .unwrap();
        assert_eq!(
            wrapper.return_points_to,
            BTreeSet::from(["param_pointee:0".to_string()])
        );
        assert!(wrapper.return_points_to_unknown);
    }

    #[test]
    fn direct_call_maps_callee_pointee_write_to_caller_slot() {
        let mut callee = constraint("writer", "usr:writer", &[], vec![]);
        callee.write_effects.push(SummaryWriteEffect {
            location: "param_pointee:0".to_string(),
            dependencies: BTreeSet::from(["param:1".to_string()]),
        });
        let wrapper = constraint(
            "wrapper",
            "usr:wrapper",
            &[],
            vec![call_with_locations(
                "c1",
                "usr:writer",
                &[&["param:0"], &["param:1"]],
                &[&["param_pointee:0"], &[]],
            )],
        );

        let summaries = solve_constraints(vec![callee, wrapper]);
        let wrapper = summaries
            .iter()
            .find(|summary| summary.function_usr.as_deref() == Some("usr:wrapper"))
            .unwrap();

        assert_eq!(
            wrapper.write_effects,
            vec![SummaryWriteEffect {
                location: "param_pointee:0".to_string(),
                dependencies: BTreeSet::from(["param:1".to_string()]),
            }]
        );
    }

    #[test]
    fn duplicate_cross_tu_constraints_do_not_create_odr_variants() {
        let first = constraint("identity-a", "usr:identity", &["param:0"], vec![]);
        let mut second = constraint("identity-b", "usr:identity", &["param:0"], vec![]);
        second.constraint_id = "constraint:other-tu".to_string();
        second.function_id = "function:other-tu".to_string();
        second.tu_id = 2;
        second.path = PathBuf::from("other.cc");

        let summaries = solve_constraints(vec![first, second]);

        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].variant_count, 1);
        assert_eq!(summaries[0].source_tu_count, 2);
        assert!(!summaries[0].unknown);
    }

    #[test]
    fn complete_multi_target_call_joins_every_summary() {
        let mut indirect = call("c1", "usr:first", &[&["param:0"], &["param:1"]]);
        indirect.callee_usr = None;
        indirect.dispatch_kind = crate::flow_facts::CallDispatchKind::FunctionPointer;
        indirect.candidate_callee_usrs =
            BTreeSet::from(["usr:first".to_string(), "usr:second".to_string()]);
        let summaries = solve_constraints(vec![
            constraint("first", "usr:first", &["param:0"], vec![]),
            constraint("second", "usr:second", &["param:1"], vec![]),
            constraint(
                "wrapper",
                "usr:wrapper",
                &["call_return:c1"],
                vec![indirect],
            ),
        ]);
        let wrapper = summaries
            .iter()
            .find(|summary| summary.function_usr.as_deref() == Some("usr:wrapper"))
            .unwrap();
        assert_eq!(
            wrapper.return_dependencies,
            BTreeSet::from(["param:0".to_string(), "param:1".to_string()])
        );
        assert!(!wrapper.unknown);
    }

    #[test]
    fn incomplete_indirect_target_preserves_known_dependency_and_unknown() {
        let mut indirect = call("c1", "usr:identity", &[&["param:0"]]);
        indirect.callee_usr = None;
        indirect.dispatch_kind = crate::flow_facts::CallDispatchKind::FunctionPointer;
        indirect.target_set_complete = false;
        indirect.unresolved = true;
        indirect
            .resolution_reasons
            .insert("callable_target_may_be_unknown".to_string());
        let summaries = solve_constraints(vec![
            constraint("identity", "usr:identity", &["param:0"], vec![]),
            constraint(
                "wrapper",
                "usr:wrapper",
                &["call_return:c1"],
                vec![indirect],
            ),
        ]);
        let wrapper = summaries
            .iter()
            .find(|summary| summary.function_usr.as_deref() == Some("usr:wrapper"))
            .unwrap();
        assert_eq!(
            wrapper.return_dependencies,
            BTreeSet::from(["param:0".to_string(), "unknown".to_string()])
        );
        assert!(wrapper.unknown);
    }

    #[test]
    fn missing_direct_callee_widens_to_unknown() {
        let summaries = solve_constraints(vec![constraint(
            "wrapper",
            "usr:wrapper",
            &["call_return:c1"],
            vec![call("c1", "usr:missing", &[&["param:0"]])],
        )]);
        assert!(summaries[0].unknown);
        assert!(summaries[0].return_dependencies.contains("unknown"));
    }
}
