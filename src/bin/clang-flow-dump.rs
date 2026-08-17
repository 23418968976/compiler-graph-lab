use clang::diagnostic;
use clang::source::{SourceLocation, SourceRange};
use clang::{Clang, Entity, EntityKind, Index};
use compiler_graph_lab::compile_db::{
    load_compile_database, normalize_path, translation_units, CompileDbError,
};
use compiler_graph_lab::flow_facts::{
    CallDispatchKind, CallFact, CfgBlockFact, CfgEdgeFact, CfgElementFact, FlowAnalysisWorld,
    FlowCollectionStatus, FlowConfidence, FlowDiagnosticFact, FlowDiagnosticSeverity, FlowEdgeFact,
    FlowEdgeKind, FlowManifest, FlowOutputPaths, FlowPosition, FlowRange, FunctionFact,
    SymbolOccurrenceFact, SymbolOccurrenceRole, VarAccessFact, VarAccessKind, FLOW_SCHEMA_VERSION,
};
use compiler_graph_lab::model::{CompilerFamily, TranslationUnit};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::error::Error;
use std::fmt;
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

const COLLECTOR: &str = "libclang_flow_seed_v1";

fn main() {
    if let Err(error) = run() {
        eprintln!("{}", error);
        std::process::exit(1);
    }
}

fn run() -> Result<(), SidecarError> {
    let cli = SidecarCli::parse(std::env::args().skip(1))?;
    dump_flow_facts(cli)
}

fn dump_flow_facts(cli: SidecarCli) -> Result<(), SidecarError> {
    let project_root = normalize_path(&cli.project_root);
    let compile_db_path = normalize_path(&cli.compile_db_path);
    let out_dir = normalize_path(&cli.out_dir);
    fs::create_dir_all(&out_dir).map_err(|source| SidecarError::Io {
        path: out_dir.clone(),
        source,
    })?;

    configure_libclang(cli.libclang_path.as_deref())?;
    let clang = Clang::new().map_err(SidecarError::LibclangUnavailable)?;
    let clang_version = Some(clang::get_version());
    let index = Index::new(&clang, false, false);

    let entries = load_compile_database(&compile_db_path)?;
    let units = translation_units(&entries);
    let compile_db_dir = compile_db_path
        .parent()
        .map(normalize_path)
        .unwrap_or_else(|| PathBuf::from("."));
    let outputs = FlowOutputPaths::under(&out_dir);
    let mut state = FlowState::default();
    let current_dir = std::env::current_dir().map_err(|source| SidecarError::Io {
        path: PathBuf::from("."),
        source,
    })?;

    for unit in &units {
        let args = libclang_arguments(unit);
        let parse_result = with_current_dir(&unit.working_dir, || {
            index
                .parser(&unit.source_path)
                .arguments(&args)
                .detailed_preprocessing_record(false)
                .keep_going(true)
                .parse()
        });
        let translation_unit = match parse_result {
            Ok(translation_unit) => {
                state.parsed_translation_units += 1;
                translation_unit
            }
            Err(source) => {
                state.failed_translation_units += 1;
                state.diagnostics.push(FlowDiagnosticFact {
                    tu_id: Some(unit.index),
                    severity: FlowDiagnosticSeverity::Error,
                    category: Some("libclang_parse_failed".to_string()),
                    message: format!("{source:?}"),
                    path: Some(unit.source_path.clone()),
                    relative_path: relative_path(&project_root, &unit.source_path),
                    range: None,
                    collector: COLLECTOR.to_string(),
                    collection_status: FlowCollectionStatus::Failed,
                });
                continue;
            }
        };

        for diagnostic in translation_unit.get_diagnostics() {
            if let Some(fact) =
                diagnostic_fact(unit.index, diagnostic, &project_root, &compile_db_dir)
            {
                state.diagnostics.push(fact);
            }
        }

        let root = translation_unit.get_entity();
        let scope = FlowScope {
            project_root: &project_root,
            compile_db_dir: &compile_db_dir,
        };
        let context = WalkContext {
            tu_id: unit.index,
            function_id: None,
            body_block_id: None,
        };
        walk_entity(root, &scope, context, &mut state);
    }

    std::env::set_current_dir(current_dir).map_err(|source| SidecarError::Io {
        path: PathBuf::from("."),
        source,
    })?;

    write_jsonl(&outputs.functions, &state.functions)?;
    write_jsonl(&outputs.cfg_blocks, &state.cfg_blocks)?;
    write_jsonl(&outputs.cfg_edges, &state.cfg_edges)?;
    write_jsonl(&outputs.cfg_elements, &state.cfg_elements)?;
    write_jsonl(&outputs.symbol_occurrences, &state.symbol_occurrences)?;
    write_jsonl(&outputs.var_accesses, &state.var_accesses)?;
    write_jsonl(&outputs.call_facts, &state.call_facts)?;
    write_jsonl(&outputs.flow_edges, &state.flow_edges)?;
    write_jsonl::<serde_json::Value>(&outputs.abstract_locations, &[])?;
    write_jsonl::<serde_json::Value>(&outputs.function_summary_constraints, &[])?;
    write_jsonl::<serde_json::Value>(&outputs.function_summaries, &[])?;
    write_jsonl::<serde_json::Value>(&outputs.call_bindings, &[])?;
    write_jsonl::<serde_json::Value>(&outputs.call_resolutions, &[])?;
    write_jsonl::<serde_json::Value>(&outputs.method_hierarchy, &[])?;
    write_jsonl(&outputs.diagnostics, &state.diagnostics)?;

    let manifest = FlowManifest {
        schema_version: FLOW_SCHEMA_VERSION,
        project_root,
        compile_db_path,
        out_dir: out_dir.clone(),
        tool_path: std::env::current_exe().ok().map(normalize_path),
        collector: COLLECTOR.to_string(),
        collector_version: clang_version,
        analysis_world: cli.analysis_world,
        translation_unit_count: units.len(),
        parsed_translation_unit_count: state.parsed_translation_units,
        failed_translation_unit_count: state.failed_translation_units,
        function_count: state.functions.len(),
        cfg_block_count: state.cfg_blocks.len(),
        cfg_edge_count: state.cfg_edges.len(),
        cfg_element_count: state.cfg_elements.len(),
        symbol_occurrence_count: state.symbol_occurrences.len(),
        var_access_count: state.var_accesses.len(),
        call_fact_count: state.call_facts.len(),
        flow_edge_count: state.flow_edges.len(),
        def_use_edge_count: 0,
        abstract_location_count: 0,
        function_summary_constraint_count: 0,
        function_summary_count: 0,
        call_binding_count: 0,
        call_resolution_count: 0,
        method_hierarchy_count: 0,
        diagnostic_count: state.diagnostics.len(),
        outputs: outputs.clone(),
        limitations: vec![
            "this v1 sidecar uses libclang because the local LLVM install does not expose Clang Tooling headers/libs".to_string(),
            "cfg_blocks and cfg_edges are synthetic per-function entry/body/exit scaffolding, not Clang CFG basic blocks".to_string(),
            "flow_edges are conservative intra-procedural seed facts only; native collector does not emit def_use"
                .to_string(),
            "pointer/reference escapes are marked as conservative unknown instead of precise alias flow".to_string(),
            "cross-function return-to-caller, virtual dispatch, template instantiation flow, and global alias analysis are not modeled".to_string(),
        ],
    };
    write_pretty_json(&outputs.manifest, &manifest)?;

    Ok(())
}

#[derive(Default)]
struct FlowState {
    parsed_translation_units: usize,
    failed_translation_units: usize,
    functions: Vec<FunctionFact>,
    cfg_blocks: Vec<CfgBlockFact>,
    cfg_edges: Vec<CfgEdgeFact>,
    cfg_elements: Vec<CfgElementFact>,
    symbol_occurrences: Vec<SymbolOccurrenceFact>,
    var_accesses: Vec<VarAccessFact>,
    call_facts: Vec<CallFact>,
    flow_edges: Vec<FlowEdgeFact>,
    diagnostics: Vec<FlowDiagnosticFact>,
    seen_functions: BTreeSet<String>,
    seen_cfg_blocks: BTreeSet<String>,
    seen_cfg_edges: BTreeSet<String>,
    seen_cfg_elements: BTreeSet<String>,
    seen_occurrences: BTreeSet<String>,
    seen_var_accesses: BTreeSet<String>,
    seen_call_facts: BTreeSet<String>,
    seen_flow_edges: BTreeSet<String>,
}

#[derive(Clone, Copy)]
struct FlowScope<'a> {
    project_root: &'a Path,
    compile_db_dir: &'a Path,
}

#[derive(Clone)]
struct WalkContext {
    tu_id: usize,
    function_id: Option<String>,
    body_block_id: Option<String>,
}

fn walk_entity(
    entity: Entity<'_>,
    scope: &FlowScope<'_>,
    context: WalkContext,
    state: &mut FlowState,
) {
    if let Some(function_id) = maybe_record_function(entity, scope, &context, state) {
        let body_block_id = format!("{function_id}:body");
        let function_context = WalkContext {
            tu_id: context.tu_id,
            function_id: Some(function_id),
            body_block_id: Some(body_block_id),
        };
        for child in entity.get_children() {
            walk_entity(child, scope, function_context.clone(), state);
        }
        return;
    }

    process_flow_entity(entity, scope, &context, state);

    for child in entity.get_children() {
        walk_entity(child, scope, context.clone(), state);
    }
}

fn maybe_record_function(
    entity: Entity<'_>,
    scope: &FlowScope<'_>,
    context: &WalkContext,
    state: &mut FlowState,
) -> Option<String> {
    if !is_function_like(entity.get_kind()) || !entity.is_definition() {
        return None;
    }
    let path_range = path_range(
        entity.get_range()?,
        scope.project_root,
        scope.compile_db_dir,
    )?;
    let function_id = stable_id(
        "function",
        &[
            context.tu_id.to_string(),
            path_range.path.to_string_lossy().into_owned(),
            range_key(&path_range.range),
            entity.get_usr().map(|usr| usr.0).unwrap_or_default(),
            entity.get_display_name().unwrap_or_default(),
        ],
    );

    if state.seen_functions.insert(function_id.clone()) {
        let parameter_usrs = entity
            .get_arguments()
            .unwrap_or_default()
            .into_iter()
            .filter_map(|argument| argument.get_usr().map(|usr| usr.0))
            .collect::<Vec<_>>();
        state.functions.push(FunctionFact {
            function_id: function_id.clone(),
            tu_id: context.tu_id,
            usr: entity.get_usr().map(|usr| usr.0),
            qualified_name: qualified_name(entity),
            display_name: entity.get_display_name(),
            path: path_range.path.clone(),
            relative_path: path_range.relative_path.clone(),
            range: path_range.range.clone(),
            parameter_usrs,
            collector: COLLECTOR.to_string(),
            collection_status: FlowCollectionStatus::Collected,
        });
        record_synthetic_cfg(context.tu_id, &function_id, &path_range, state);
    }

    Some(function_id)
}

fn process_flow_entity(
    entity: Entity<'_>,
    scope: &FlowScope<'_>,
    context: &WalkContext,
    state: &mut FlowState,
) {
    match entity.get_kind() {
        EntityKind::DeclRefExpr => {
            let _ = record_occurrence(entity, SymbolOccurrenceRole::Read, scope, context, state);
        }
        EntityKind::MemberRefExpr => {
            let occurrence_id =
                record_occurrence(entity, SymbolOccurrenceRole::Read, scope, context, state);
            if occurrence_id.is_some() {
                add_cfg_element(entity, scope, context, state);
            }
        }
        EntityKind::VarDecl | EntityKind::ParmDecl => {
            let write_id = record_declaration_occurrence(
                entity,
                SymbolOccurrenceRole::Write,
                scope,
                context,
                state,
            );
            let refs = collect_reference_entities(entity);
            for reference in refs {
                let read_id =
                    record_occurrence(reference, SymbolOccurrenceRole::Read, scope, context, state);
                if let (Some(from), Some(to), Some(range)) = (
                    read_id,
                    write_id.clone(),
                    entity.get_range().and_then(|range| {
                        path_range(range, scope.project_root, scope.compile_db_dir)
                    }),
                ) {
                    add_flow_edge(
                        FlowEdgeKind::Initializer,
                        from,
                        to,
                        context.tu_id,
                        &range,
                        state,
                    );
                }
            }
            add_cfg_element(entity, scope, context, state);
        }
        EntityKind::BinaryOperator | EntityKind::CompoundAssignOperator => {
            if is_assignment_like(entity, scope) {
                let refs = collect_reference_entities(entity);
                if refs.len() >= 2 {
                    let lhs_role = if entity.get_kind() == EntityKind::CompoundAssignOperator {
                        SymbolOccurrenceRole::ReadWrite
                    } else {
                        SymbolOccurrenceRole::Write
                    };
                    let lhs_id = record_occurrence(refs[0], lhs_role, scope, context, state);
                    let lhs_is_field = refs[0].get_kind() == EntityKind::MemberRefExpr;
                    for reference in refs.into_iter().skip(1) {
                        let rhs_id = record_occurrence(
                            reference,
                            SymbolOccurrenceRole::Read,
                            scope,
                            context,
                            state,
                        );
                        if let (Some(from), Some(to), Some(range)) = (
                            rhs_id,
                            lhs_id.clone(),
                            entity.get_range().and_then(|range| {
                                path_range(range, scope.project_root, scope.compile_db_dir)
                            }),
                        ) {
                            add_flow_edge(
                                FlowEdgeKind::Assignment,
                                from.clone(),
                                to.clone(),
                                context.tu_id,
                                &range,
                                state,
                            );
                            if lhs_is_field {
                                add_flow_edge(
                                    FlowEdgeKind::FieldAccess,
                                    from,
                                    to,
                                    context.tu_id,
                                    &range,
                                    state,
                                );
                            }
                        }
                    }
                }
                add_cfg_element(entity, scope, context, state);
            }
        }
        EntityKind::ReturnStmt => {
            let return_id = record_synthetic_occurrence(
                entity,
                SymbolOccurrenceRole::Return,
                "__return",
                scope,
                context,
                state,
            );
            for reference in collect_reference_entities(entity) {
                let read_id =
                    record_occurrence(reference, SymbolOccurrenceRole::Read, scope, context, state);
                if let (Some(from), Some(to), Some(range)) = (
                    read_id,
                    return_id.clone(),
                    entity.get_range().and_then(|range| {
                        path_range(range, scope.project_root, scope.compile_db_dir)
                    }),
                ) {
                    add_flow_edge(
                        FlowEdgeKind::ReturnValue,
                        from,
                        to,
                        context.tu_id,
                        &range,
                        state,
                    );
                }
            }
            add_cfg_element(entity, scope, context, state);
        }
        EntityKind::CallExpr => {
            let call_id = record_synthetic_occurrence(
                entity,
                SymbolOccurrenceRole::Call,
                "__call",
                scope,
                context,
                state,
            );
            let mut argument_occurrence_ids = Vec::new();
            for reference in collect_reference_entities(entity) {
                let read_id =
                    record_occurrence(reference, SymbolOccurrenceRole::Read, scope, context, state);
                if let Some(read_id) = read_id {
                    argument_occurrence_ids.push(read_id.clone());
                    if let (Some(to), Some(range)) = (
                        call_id.clone(),
                        entity.get_range().and_then(|range| {
                            path_range(range, scope.project_root, scope.compile_db_dir)
                        }),
                    ) {
                        add_flow_edge(
                            FlowEdgeKind::CallArgument,
                            read_id,
                            to,
                            context.tu_id,
                            &range,
                            state,
                        );
                    }
                }
            }
            if let Some(call_id) = call_id {
                add_call_fact(
                    entity,
                    call_id,
                    argument_occurrence_ids,
                    scope,
                    context,
                    state,
                );
            }
            add_cfg_element(entity, scope, context, state);
        }
        EntityKind::UnaryOperator | EntityKind::UnaryExpr => {
            let text = source_text(entity, scope).unwrap_or_default();
            if text.contains('&') {
                let escape_id = record_synthetic_occurrence(
                    entity,
                    SymbolOccurrenceRole::Unknown,
                    "__escape",
                    scope,
                    context,
                    state,
                );
                for reference in collect_reference_entities(entity) {
                    let address_id = record_occurrence(
                        reference,
                        SymbolOccurrenceRole::AddressTaken,
                        scope,
                        context,
                        state,
                    );
                    if let (Some(from), Some(to), Some(range)) = (
                        address_id,
                        escape_id.clone(),
                        entity.get_range().and_then(|range| {
                            path_range(range, scope.project_root, scope.compile_db_dir)
                        }),
                    ) {
                        add_flow_edge(
                            FlowEdgeKind::ConservativeEscape,
                            from,
                            to,
                            context.tu_id,
                            &range,
                            state,
                        );
                    }
                }
                add_cfg_element(entity, scope, context, state);
            } else if text.contains("++") || text.contains("--") {
                for reference in collect_reference_entities(entity) {
                    let _ = record_occurrence(
                        reference,
                        SymbolOccurrenceRole::ReadWrite,
                        scope,
                        context,
                        state,
                    );
                }
                add_cfg_element(entity, scope, context, state);
            }
        }
        _ => {}
    }
}

fn record_synthetic_cfg(
    tu_id: usize,
    function_id: &str,
    path_range: &PathRange,
    state: &mut FlowState,
) {
    let blocks = [
        (format!("{function_id}:entry"), "entry"),
        (format!("{function_id}:body"), "body"),
        (format!("{function_id}:exit"), "exit"),
    ];
    for (block_id, label) in blocks {
        if state.seen_cfg_blocks.insert(block_id.clone()) {
            state.cfg_blocks.push(CfgBlockFact {
                block_id,
                function_id: function_id.to_string(),
                tu_id,
                label: label.to_string(),
                path: path_range.path.clone(),
                relative_path: path_range.relative_path.clone(),
                range: path_range.range.clone(),
                synthetic: true,
                collector: COLLECTOR.to_string(),
                collection_status: FlowCollectionStatus::Collected,
            });
        }
    }
    let edges = [
        (
            format!("{function_id}:entry"),
            format!("{function_id}:body"),
            "entry_to_body",
        ),
        (
            format!("{function_id}:body"),
            format!("{function_id}:exit"),
            "body_to_exit",
        ),
    ];
    for (from_block_id, to_block_id, kind) in edges {
        let edge_id = stable_id("cfg_edge", &[from_block_id.clone(), to_block_id.clone()]);
        if state.seen_cfg_edges.insert(edge_id.clone()) {
            state.cfg_edges.push(CfgEdgeFact {
                edge_id,
                function_id: function_id.to_string(),
                tu_id,
                from_block_id,
                to_block_id,
                kind: kind.to_string(),
                synthetic: true,
                collector: COLLECTOR.to_string(),
                collection_status: FlowCollectionStatus::Collected,
            });
        }
    }
}

fn add_cfg_element(
    entity: Entity<'_>,
    scope: &FlowScope<'_>,
    context: &WalkContext,
    state: &mut FlowState,
) {
    let Some(function_id) = context.function_id.as_ref() else {
        return;
    };
    let Some(block_id) = context.body_block_id.as_ref() else {
        return;
    };
    let Some(path_range) = entity
        .get_range()
        .and_then(|range| path_range(range, scope.project_root, scope.compile_db_dir))
    else {
        return;
    };
    let element_id = stable_id(
        "cfg_element",
        &[
            context.tu_id.to_string(),
            function_id.clone(),
            format!("{:?}", entity.get_kind()),
            path_range.path.to_string_lossy().into_owned(),
            range_key(&path_range.range),
        ],
    );
    if state.seen_cfg_elements.insert(element_id.clone()) {
        state.cfg_elements.push(CfgElementFact {
            element_id,
            function_id: function_id.clone(),
            block_id: block_id.clone(),
            tu_id: context.tu_id,
            statement_kind: format!("{:?}", entity.get_kind()),
            path: path_range.path,
            relative_path: path_range.relative_path,
            range: path_range.range,
            collector: COLLECTOR.to_string(),
            collection_status: FlowCollectionStatus::Collected,
        });
    }
}

fn record_occurrence(
    entity: Entity<'_>,
    role: SymbolOccurrenceRole,
    scope: &FlowScope<'_>,
    context: &WalkContext,
    state: &mut FlowState,
) -> Option<String> {
    let target = entity.get_reference().or_else(|| Some(entity));
    record_occurrence_with_target(entity, target, role, scope, context, state)
}

fn record_declaration_occurrence(
    entity: Entity<'_>,
    role: SymbolOccurrenceRole,
    scope: &FlowScope<'_>,
    context: &WalkContext,
    state: &mut FlowState,
) -> Option<String> {
    record_occurrence_with_target(entity, Some(entity), role, scope, context, state)
}

fn record_synthetic_occurrence(
    entity: Entity<'_>,
    role: SymbolOccurrenceRole,
    target_name: &str,
    scope: &FlowScope<'_>,
    context: &WalkContext,
    state: &mut FlowState,
) -> Option<String> {
    let path_range = entity
        .get_range()
        .and_then(|range| path_range(range, scope.project_root, scope.compile_db_dir))?;
    let occurrence_id = stable_id(
        "occurrence",
        &[
            context.tu_id.to_string(),
            format!("{role:?}"),
            target_name.to_string(),
            path_range.path.to_string_lossy().into_owned(),
            range_key(&path_range.range),
        ],
    );
    if state.seen_occurrences.insert(occurrence_id.clone()) {
        state.symbol_occurrences.push(SymbolOccurrenceFact {
            occurrence_id: occurrence_id.clone(),
            tu_id: context.tu_id,
            role,
            target_usr: None,
            target_name: Some(target_name.to_string()),
            access_path: None,
            enclosing_function_id: context.function_id.clone(),
            path: path_range.path,
            relative_path: path_range.relative_path,
            range: path_range.range,
            confidence: FlowConfidence::SyntacticIntraProcedural,
            cfg_block_id: None,
            cfg_element_id: None,
            collector: COLLECTOR.to_string(),
            collection_status: FlowCollectionStatus::Collected,
        });
    }
    Some(occurrence_id)
}

fn record_occurrence_with_target(
    entity: Entity<'_>,
    target: Option<Entity<'_>>,
    role: SymbolOccurrenceRole,
    scope: &FlowScope<'_>,
    context: &WalkContext,
    state: &mut FlowState,
) -> Option<String> {
    let path_range = entity
        .get_range()
        .and_then(|range| path_range(range, scope.project_root, scope.compile_db_dir))?;
    let target_usr = target.and_then(|target| target.get_usr().map(|usr| usr.0));
    let target_name = target
        .and_then(|target| target.get_display_name().or_else(|| target.get_name()))
        .or_else(|| entity.get_display_name().or_else(|| entity.get_name()));
    let occurrence_id = stable_id(
        "occurrence",
        &[
            context.tu_id.to_string(),
            format!("{role:?}"),
            target_usr.clone().unwrap_or_default(),
            target_name.clone().unwrap_or_default(),
            path_range.path.to_string_lossy().into_owned(),
            range_key(&path_range.range),
        ],
    );
    if state.seen_occurrences.insert(occurrence_id.clone()) {
        state.symbol_occurrences.push(SymbolOccurrenceFact {
            occurrence_id: occurrence_id.clone(),
            tu_id: context.tu_id,
            role,
            target_usr: target_usr.clone(),
            target_name: target_name.clone(),
            access_path: None,
            enclosing_function_id: context.function_id.clone(),
            path: path_range.path.clone(),
            relative_path: path_range.relative_path.clone(),
            range: path_range.range.clone(),
            confidence: FlowConfidence::CompilerAst,
            cfg_block_id: None,
            cfg_element_id: None,
            collector: COLLECTOR.to_string(),
            collection_status: FlowCollectionStatus::Collected,
        });
    }
    if let Some(access_kind) = access_kind_for(role, entity.get_kind()) {
        let access_id = stable_id("var_access", &[occurrence_id.clone()]);
        if state.seen_var_accesses.insert(access_id.clone()) {
            state.var_accesses.push(VarAccessFact {
                access_id,
                occurrence_id: occurrence_id.clone(),
                tu_id: context.tu_id,
                access_kind,
                target_usr,
                target_name,
                access_path: None,
                enclosing_function_id: context.function_id.clone(),
                path: path_range.path,
                relative_path: path_range.relative_path,
                range: path_range.range,
                confidence: FlowConfidence::CompilerAst,
                cfg_block_id: None,
                cfg_element_id: None,
                collector: COLLECTOR.to_string(),
                collection_status: FlowCollectionStatus::Collected,
            });
        }
    }
    Some(occurrence_id)
}

fn add_call_fact(
    entity: Entity<'_>,
    call_id: String,
    argument_occurrence_ids: Vec<String>,
    scope: &FlowScope<'_>,
    context: &WalkContext,
    state: &mut FlowState,
) {
    let Some(path_range) = entity
        .get_range()
        .and_then(|range| path_range(range, scope.project_root, scope.compile_db_dir))
    else {
        return;
    };
    let callee = entity.get_reference();
    let callee_usr = callee.and_then(|target| target.get_usr().map(|usr| usr.0));
    let callee_name =
        callee.and_then(|target| target.get_display_name().or_else(|| target.get_name()));
    if state.seen_call_facts.insert(call_id.clone()) {
        state.call_facts.push(CallFact {
            call_id,
            tu_id: context.tu_id,
            callee_usr: callee_usr.clone(),
            callee_name,
            dispatch_kind: if callee_usr.is_some() {
                CallDispatchKind::Direct
            } else {
                CallDispatchKind::Unknown
            },
            candidate_callee_usrs: callee_usr.iter().cloned().collect(),
            target_set_complete: callee_usr.is_some(),
            resolution_reasons: Vec::new(),
            enclosing_function_id: context.function_id.clone(),
            argument_occurrence_ids,
            argument_occurrence_groups: Vec::new(),
            receiver_occurrence_ids: Vec::new(),
            result_occurrence_id: None,
            path: path_range.path,
            relative_path: path_range.relative_path,
            range: path_range.range,
            confidence: FlowConfidence::CompilerAst,
            cfg_block_id: None,
            cfg_element_id: None,
            collector: COLLECTOR.to_string(),
            collection_status: FlowCollectionStatus::Collected,
        });
    }
}

fn add_flow_edge(
    kind: FlowEdgeKind,
    from_occurrence_id: String,
    to_occurrence_id: String,
    tu_id: usize,
    evidence: &PathRange,
    state: &mut FlowState,
) {
    let edge_id = stable_id(
        "flow_edge",
        &[
            tu_id.to_string(),
            format!("{kind:?}"),
            from_occurrence_id.clone(),
            to_occurrence_id.clone(),
            evidence.path.to_string_lossy().into_owned(),
            range_key(&evidence.range),
        ],
    );
    if state.seen_flow_edges.insert(edge_id.clone()) {
        state.flow_edges.push(FlowEdgeFact {
            edge_id,
            tu_id,
            kind,
            from_occurrence_id,
            to_occurrence_id,
            evidence_path: evidence.path.clone(),
            evidence_relative_path: evidence.relative_path.clone(),
            evidence_range: evidence.range.clone(),
            confidence: if kind == FlowEdgeKind::ConservativeEscape {
                FlowConfidence::ConservativeUnknown
            } else {
                FlowConfidence::SyntacticIntraProcedural
            },
            call_id: None,
            summary_id: None,
            cfg_block_id: None,
            cfg_element_id: None,
            collector: COLLECTOR.to_string(),
            collection_status: FlowCollectionStatus::Collected,
        });
    }
}

fn collect_reference_entities<'tu>(entity: Entity<'tu>) -> Vec<Entity<'tu>> {
    let mut refs = Vec::new();
    collect_reference_entities_inner(entity, &mut refs);
    refs.sort_by_key(|reference| {
        reference
            .get_range()
            .map(|range| range.get_start().get_spelling_location().offset)
            .unwrap_or(u32::MAX)
    });
    refs
}

fn collect_reference_entities_inner<'tu>(entity: Entity<'tu>, refs: &mut Vec<Entity<'tu>>) {
    match entity.get_kind() {
        EntityKind::DeclRefExpr | EntityKind::MemberRefExpr => refs.push(entity),
        _ => {}
    }
    for child in entity.get_children() {
        collect_reference_entities_inner(child, refs);
    }
}

fn is_function_like(kind: EntityKind) -> bool {
    matches!(
        kind,
        EntityKind::FunctionDecl
            | EntityKind::Method
            | EntityKind::Constructor
            | EntityKind::Destructor
            | EntityKind::ConversionFunction
            | EntityKind::FunctionTemplate
    )
}

fn is_assignment_like(entity: Entity<'_>, scope: &FlowScope<'_>) -> bool {
    if entity.get_kind() == EntityKind::CompoundAssignOperator {
        return true;
    }
    let text = source_text(entity, scope).unwrap_or_default();
    contains_assignment_operator(&text)
}

fn contains_assignment_operator(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let current = bytes[index] as char;
        let next = bytes.get(index + 1).copied().map(char::from);
        let next2 = bytes.get(index + 2).copied().map(char::from);
        let assignment = match current {
            '=' => next != Some('='),
            '+' | '-' | '*' | '/' | '%' | '^' => next == Some('='),
            '&' | '|' => next == Some('=') && next2 != Some(current),
            '<' => next == Some('<') && next2 == Some('='),
            '>' => next == Some('>') && next2 == Some('='),
            _ => false,
        };
        if assignment {
            return true;
        }
        index += 1;
    }
    false
}

fn source_text(entity: Entity<'_>, scope: &FlowScope<'_>) -> Option<String> {
    let range = entity.get_range()?;
    let path_range = path_range(range, scope.project_root, scope.compile_db_dir)?;
    let start = path_range.range.start.offset as usize;
    let end = path_range.range.end.offset as usize;
    if end <= start {
        return None;
    }
    let bytes = fs::read(path_range.path).ok()?;
    let slice = bytes.get(start..end)?;
    Some(String::from_utf8_lossy(slice).into_owned())
}

fn access_kind_for(role: SymbolOccurrenceRole, entity_kind: EntityKind) -> Option<VarAccessKind> {
    match (role, entity_kind) {
        (SymbolOccurrenceRole::Read, EntityKind::MemberRefExpr) => Some(VarAccessKind::FieldRead),
        (SymbolOccurrenceRole::Write, EntityKind::MemberRefExpr) => Some(VarAccessKind::FieldWrite),
        (SymbolOccurrenceRole::Read, _) => Some(VarAccessKind::Read),
        (SymbolOccurrenceRole::Write, _) => Some(VarAccessKind::Write),
        (SymbolOccurrenceRole::ReadWrite, _) => Some(VarAccessKind::ReadWrite),
        (SymbolOccurrenceRole::AddressTaken, _) => Some(VarAccessKind::AddressTaken),
        (SymbolOccurrenceRole::Unknown, _) => Some(VarAccessKind::Unknown),
        (SymbolOccurrenceRole::Call | SymbolOccurrenceRole::Return, _) => None,
    }
}

fn diagnostic_fact(
    tu_id: usize,
    diagnostic: diagnostic::Diagnostic<'_>,
    project_root: &Path,
    compile_db_dir: &Path,
) -> Option<FlowDiagnosticFact> {
    let location = diagnostic.get_location();
    let path_range = location_path_range(location, project_root, compile_db_dir).or_else(|| {
        diagnostic
            .get_ranges()
            .into_iter()
            .find_map(|range| path_range(range, project_root, compile_db_dir))
    });
    let severity = match diagnostic.get_severity() {
        diagnostic::Severity::Ignored | diagnostic::Severity::Note => FlowDiagnosticSeverity::Info,
        diagnostic::Severity::Warning => FlowDiagnosticSeverity::Warning,
        diagnostic::Severity::Error | diagnostic::Severity::Fatal => FlowDiagnosticSeverity::Error,
    };

    Some(FlowDiagnosticFact {
        tu_id: Some(tu_id),
        severity,
        category: None,
        message: diagnostic.get_text(),
        path: path_range.as_ref().map(|range| range.path.clone()),
        relative_path: path_range
            .as_ref()
            .and_then(|range| range.relative_path.clone()),
        range: path_range.map(|range| range.range),
        collector: COLLECTOR.to_string(),
        collection_status: FlowCollectionStatus::Collected,
    })
}

struct PathRange {
    path: PathBuf,
    relative_path: Option<PathBuf>,
    range: FlowRange,
}

fn path_range(
    range: SourceRange<'_>,
    project_root: &Path,
    compile_db_dir: &Path,
) -> Option<PathRange> {
    let start = range.get_start().get_spelling_location();
    let end = range.get_end().get_spelling_location();
    let file = start.file?;
    let path = normalize_path(file.get_path());
    if !is_path_in_source_scope(project_root, compile_db_dir, &path) {
        return None;
    }
    Some(PathRange {
        relative_path: relative_path(project_root, &path),
        path,
        range: FlowRange {
            start: FlowPosition {
                line: start.line,
                column: start.column,
                offset: start.offset,
            },
            end: FlowPosition {
                line: end.line,
                column: end.column,
                offset: end.offset,
            },
        },
    })
}

fn location_path_range(
    location: SourceLocation<'_>,
    project_root: &Path,
    compile_db_dir: &Path,
) -> Option<PathRange> {
    let location = location.get_spelling_location();
    let file = location.file?;
    let path = normalize_path(file.get_path());
    if !is_path_in_source_scope(project_root, compile_db_dir, &path) {
        return None;
    }
    Some(PathRange {
        relative_path: relative_path(project_root, &path),
        path,
        range: FlowRange {
            start: FlowPosition {
                line: location.line,
                column: location.column,
                offset: location.offset,
            },
            end: FlowPosition {
                line: location.line,
                column: location.column,
                offset: location.offset,
            },
        },
    })
}

fn is_path_in_source_scope(project_root: &Path, compile_db_dir: &Path, path: &Path) -> bool {
    let path = normalize_path(path);
    path.starts_with(project_root) || path.starts_with(compile_db_dir)
}

fn relative_path(project_root: &Path, path: &Path) -> Option<PathBuf> {
    normalize_path(path)
        .strip_prefix(project_root)
        .ok()
        .map(PathBuf::from)
}

fn qualified_name(entity: Entity<'_>) -> Option<String> {
    let mut names = Vec::new();
    if let Some(name) = entity.get_name() {
        if !name.is_empty() && !looks_like_synthetic_parent_name(&name) {
            names.push(name);
        }
    }
    let mut parent = entity.get_semantic_parent();
    while let Some(current) = parent {
        match current.get_kind() {
            EntityKind::TranslationUnit => break,
            _ => {
                if let Some(name) = current.get_name() {
                    if !name.is_empty() && !looks_like_synthetic_parent_name(&name) {
                        names.push(name);
                    }
                }
            }
        }
        parent = current.get_semantic_parent();
    }
    if names.is_empty() {
        None
    } else {
        names.reverse();
        Some(names.join("::"))
    }
}

fn looks_like_synthetic_parent_name(name: &str) -> bool {
    name.contains(':') || name.contains('\\') || name.contains('/')
}

fn range_key(range: &FlowRange) -> String {
    format!(
        "{}:{}:{}-{}:{}:{}",
        range.start.line,
        range.start.column,
        range.start.offset,
        range.end.line,
        range.end.column,
        range.end.offset
    )
}

fn stable_id(prefix: &str, fields: &[String]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(prefix.as_bytes());
    hasher.update([0]);
    for field in fields {
        hasher.update(field.as_bytes());
        hasher.update([0]);
    }
    let digest = hasher.finalize();
    format!("{prefix}:{}", hex_prefix(&digest[..], 16))
}

fn hex_prefix(bytes: &[u8], n: usize) -> String {
    let full = bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    full.chars().take(n).collect()
}

fn libclang_arguments(unit: &TranslationUnit) -> Vec<String> {
    let mut args = Vec::new();
    if matches!(
        unit.compiler.family,
        CompilerFamily::ClangCl | CompilerFamily::Msvc
    ) {
        args.push("--driver-mode=cl".to_string());
    }

    let mut iter = unit.arguments.iter().skip(1).peekable();
    while let Some(arg) = iter.next() {
        if arg == "-c" || arg == "/c" || arg == "--" || arg == "-fsyntax-only" {
            continue;
        }
        if matches!(arg.as_str(), "-o" | "/Fo" | "/Fe" | "/Fd") {
            let _ = iter.next();
            continue;
        }
        if arg.starts_with("-o")
            || arg.starts_with("/Fo")
            || arg.starts_with("/Fe")
            || arg.starts_with("/Fd")
        {
            continue;
        }
        let resolved = if Path::new(arg).is_absolute() {
            normalize_path(arg)
        } else {
            normalize_path(unit.working_dir.join(arg))
        };
        if resolved == unit.source_path {
            continue;
        }
        args.push(arg.clone());
    }

    args
}

fn configure_libclang(explicit_path: Option<&Path>) -> Result<(), SidecarError> {
    if let Some(path) = explicit_path {
        if !path.exists() {
            return Err(SidecarError::LibclangUnavailable(format!(
                "explicit libclang path does not exist: {}",
                path.display()
            )));
        }
        std::env::set_var("LIBCLANG_PATH", path);
        return Ok(());
    }
    if std::env::var_os("LIBCLANG_PATH").is_none() {
        let default_path = PathBuf::from(r"C:\Program Files\LLVM\bin\libclang.dll");
        if default_path.is_file() {
            std::env::set_var("LIBCLANG_PATH", default_path);
        }
    }
    Ok(())
}

fn with_current_dir<T, F>(dir: &Path, f: F) -> T
where
    F: FnOnce() -> T,
{
    let previous = std::env::current_dir().ok();
    let _ = std::env::set_current_dir(dir);
    let result = f();
    if let Some(previous) = previous {
        let _ = std::env::set_current_dir(previous);
    }
    result
}

fn write_jsonl<T: Serialize>(path: &Path, values: &[T]) -> Result<(), SidecarError> {
    let file = File::create(path).map_err(|source| SidecarError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut writer = BufWriter::new(file);
    for value in values {
        serde_json::to_writer(&mut writer, value).map_err(|source| SidecarError::Json {
            path: path.to_path_buf(),
            source,
        })?;
        writer.write_all(b"\n").map_err(|source| SidecarError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    }
    Ok(())
}

fn write_pretty_json<T: Serialize>(path: &Path, value: &T) -> Result<(), SidecarError> {
    let json = serde_json::to_string_pretty(value).map_err(|source| SidecarError::Json {
        path: path.to_path_buf(),
        source,
    })?;
    fs::write(path, json).map_err(|source| SidecarError::Io {
        path: path.to_path_buf(),
        source,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SidecarCli {
    project_root: PathBuf,
    compile_db_path: PathBuf,
    out_dir: PathBuf,
    libclang_path: Option<PathBuf>,
    analysis_world: FlowAnalysisWorld,
}

impl SidecarCli {
    fn parse(args: impl IntoIterator<Item = String>) -> Result<Self, SidecarError> {
        let mut project_root = None;
        let mut compile_db_path = None;
        let mut out_dir = None;
        let mut libclang_path = None;
        let mut analysis_world = FlowAnalysisWorld::OpenWorld;
        let mut args = args.into_iter();

        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--project-root" | "--root" => {
                    project_root = Some(read_path_value(&arg, args.next())?);
                }
                "--compdb" | "--compile-db" => {
                    compile_db_path = Some(read_path_value(&arg, args.next())?);
                }
                "--out" => {
                    out_dir = Some(read_path_value(&arg, args.next())?);
                }
                "--libclang-path" => {
                    libclang_path = Some(read_path_value(&arg, args.next())?);
                }
                "--analysis-world" => {
                    analysis_world = parse_analysis_world(args.next())?;
                }
                "-h" | "--help" => return Err(SidecarError::Usage(usage())),
                _ => {
                    if let Some(value) = arg.strip_prefix("--project-root=") {
                        project_root = Some(PathBuf::from(value));
                    } else if let Some(value) = arg.strip_prefix("--root=") {
                        project_root = Some(PathBuf::from(value));
                    } else if let Some(value) = arg.strip_prefix("--compdb=") {
                        compile_db_path = Some(PathBuf::from(value));
                    } else if let Some(value) = arg.strip_prefix("--compile-db=") {
                        compile_db_path = Some(PathBuf::from(value));
                    } else if let Some(value) = arg.strip_prefix("--out=") {
                        out_dir = Some(PathBuf::from(value));
                    } else if let Some(value) = arg.strip_prefix("--libclang-path=") {
                        libclang_path = Some(PathBuf::from(value));
                    } else if let Some(value) = arg.strip_prefix("--analysis-world=") {
                        analysis_world = parse_analysis_world(Some(value.to_string()))?;
                    } else {
                        return Err(SidecarError::Usage(format!(
                            "unknown argument: {}\n\n{}",
                            arg,
                            usage()
                        )));
                    }
                }
            }
        }

        let project_root = normalize_path(project_root.ok_or_else(|| {
            SidecarError::Usage(format!("missing --project-root\n\n{}", usage()))
        })?);
        let compile_db_path = normalize_path(resolve_cli_path(
            &project_root,
            &compile_db_path
                .ok_or_else(|| SidecarError::Usage(format!("missing --compdb\n\n{}", usage())))?,
        ));
        let out_dir = normalize_path(resolve_cli_path(
            &project_root,
            &out_dir.ok_or_else(|| SidecarError::Usage(format!("missing --out\n\n{}", usage())))?,
        ));
        let libclang_path =
            libclang_path.map(|path| normalize_path(resolve_cli_path(&project_root, &path)));

        Ok(Self {
            project_root,
            compile_db_path,
            out_dir,
            libclang_path,
            analysis_world,
        })
    }
}

fn parse_analysis_world(value: Option<String>) -> Result<FlowAnalysisWorld, SidecarError> {
    match value.as_deref() {
        Some("open_world") => Ok(FlowAnalysisWorld::OpenWorld),
        Some("closed_program") => Ok(FlowAnalysisWorld::ClosedProgram),
        Some(value) => Err(SidecarError::Usage(format!(
            "invalid --analysis-world value {value}\n\n{}",
            usage()
        ))),
        None => Err(SidecarError::Usage(format!(
            "missing value for --analysis-world\n\n{}",
            usage()
        ))),
    }
}

fn read_path_value(flag: &str, value: Option<String>) -> Result<PathBuf, SidecarError> {
    value
        .map(PathBuf::from)
        .ok_or_else(|| SidecarError::Usage(format!("missing value for {}\n\n{}", flag, usage())))
}

fn resolve_cli_path(root: &Path, value: &Path) -> PathBuf {
    if value.is_absolute() {
        value.to_path_buf()
    } else {
        root.join(value)
    }
}

fn usage() -> String {
    "usage: clang-flow-dump --project-root PATH --compdb PATH --out PATH [--libclang-path PATH] [--analysis-world open_world|closed_program]"
        .to_string()
}

#[derive(Debug)]
enum SidecarError {
    Usage(String),
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    Json {
        path: PathBuf,
        source: serde_json::Error,
    },
    CompileDb(CompileDbError),
    LibclangUnavailable(String),
}

impl fmt::Display for SidecarError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SidecarError::Usage(message) => f.write_str(message),
            SidecarError::Io { path, source } => {
                write!(f, "I/O error at {}: {}", path.display(), source)
            }
            SidecarError::Json { path, source } => {
                write!(f, "JSON error at {}: {}", path.display(), source)
            }
            SidecarError::CompileDb(source) => write!(f, "{}", source),
            SidecarError::LibclangUnavailable(message) => {
                write!(f, "libclang unavailable: {message}")
            }
        }
    }
}

impl Error for SidecarError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            SidecarError::Usage(_) => None,
            SidecarError::Io { source, .. } => Some(source),
            SidecarError::Json { source, .. } => Some(source),
            SidecarError::CompileDb(source) => Some(source),
            SidecarError::LibclangUnavailable(_) => None,
        }
    }
}

impl From<CompileDbError> for SidecarError {
    fn from(source: CompileDbError) -> Self {
        Self::CompileDb(source)
    }
}
