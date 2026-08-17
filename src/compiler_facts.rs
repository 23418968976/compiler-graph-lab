use crate::clang_deps::scan_project_dependencies;
use crate::compile_db::{load_compile_database, normalize_path, translation_units, CompileDbError};
use crate::model::{
    CompilerFamily, DiagnosticSeverity, ProjectSourceSnapshot, SourceKind, TranslationUnit,
};
use crate::source_reader::build_project_source_snapshot;
use clang::diagnostic;
use clang::source::{SourceLocation, SourceRange};
use clang::{Clang, Entity, EntityKind, EntityVisitResult, Index};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

const SCHEMA_VERSION: u32 = 1;
const SOURCE_COLLECTOR: &str = "compiler_graph_lab_source";
const CLANG_COLLECTOR: &str = "libclang";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompilerFactDumpRequest {
    pub project_root: PathBuf,
    pub compile_db_path: PathBuf,
    pub out_dir: PathBuf,
    pub libclang_path: Option<PathBuf>,
    pub collect_clang_facts: bool,
}

pub fn dump_compiler_facts(
    request: &CompilerFactDumpRequest,
) -> Result<CompilerFactDumpOutput, CompilerFactError> {
    let project_root = normalize_path(&request.project_root);
    let compile_db_path = normalize_path(&request.compile_db_path);
    let out_dir = normalize_path(&request.out_dir);
    fs::create_dir_all(&out_dir).map_err(|source| CompilerFactError::Io {
        path: out_dir.clone(),
        source,
    })?;

    let entries = load_compile_database(&compile_db_path)?;
    let units = translation_units(&entries);
    let scans = scan_project_dependencies(&units);
    let snapshot = build_project_source_snapshot(&project_root, &compile_db_path, &units, &scans);

    let compile_db_dir = compile_db_path
        .parent()
        .map(normalize_path)
        .unwrap_or_else(|| PathBuf::from("."));
    let source_path_to_tus = source_path_to_tus(&snapshot);
    let mut translation_unit_facts = translation_unit_facts(&units);
    let source_file_facts = source_file_facts(&snapshot, &source_path_to_tus);
    let dependency_facts = dependency_facts(&snapshot, &source_path_to_tus);
    let mut diagnostic_facts = source_diagnostic_facts(&snapshot, &source_path_to_tus);
    let mut preprocessor_facts = Vec::new();
    let mut declaration_facts = Vec::new();
    let mut limitations = vec![
        "system headers are excluded by default".to_string(),
        "source file contents are not written to fact outputs".to_string(),
        "v1 dumps compiler facts only; it does not infer refs, calls, CFG, or dataflow".to_string(),
    ];
    let mut libclang_version = None;

    if request.collect_clang_facts {
        let clang_output = collect_libclang_facts(LibclangFactRequest {
            project_root: &project_root,
            compile_db_dir: &compile_db_dir,
            units: &units,
            libclang_path: request.libclang_path.as_deref(),
        })?;
        libclang_version = clang_output.version;
        preprocessor_facts = clang_output.preprocessor_facts;
        declaration_facts = clang_output.declaration_facts;
        diagnostic_facts.extend(clang_output.diagnostic_facts);
        translation_unit_facts =
            merge_tu_statuses(translation_unit_facts, clang_output.tu_statuses);
        limitations.push(
            "macro undef is captured only when libclang exposes it as a preprocessing directive"
                .to_string(),
        );
    } else {
        limitations
            .push("libclang semantic and preprocessor collectors were not requested".to_string());
    }

    let outputs = CompilerFactOutputPaths {
        manifest: out_dir.join("compiler_fact_manifest.json"),
        translation_units: out_dir.join("translation_units.jsonl"),
        source_files: out_dir.join("source_files.jsonl"),
        dependencies: out_dir.join("dependencies.jsonl"),
        preprocessor_facts: out_dir.join("preprocessor_facts.jsonl"),
        ast_declarations: out_dir.join("ast_declarations.jsonl"),
        diagnostics: out_dir.join("diagnostics.jsonl"),
    };

    write_jsonl(&outputs.translation_units, &translation_unit_facts)?;
    write_jsonl(&outputs.source_files, &source_file_facts)?;
    write_jsonl(&outputs.dependencies, &dependency_facts)?;
    write_jsonl(&outputs.preprocessor_facts, &preprocessor_facts)?;
    write_jsonl(&outputs.ast_declarations, &declaration_facts)?;
    write_jsonl(&outputs.diagnostics, &diagnostic_facts)?;

    let manifest = CompilerFactManifest {
        schema_version: SCHEMA_VERSION,
        project_root,
        compile_db_path,
        out_dir: out_dir.clone(),
        libclang_path: request.libclang_path.clone(),
        libclang_version,
        collect_clang_facts: request.collect_clang_facts,
        include_system_headers: false,
        translation_unit_count: translation_unit_facts.len(),
        source_file_count: source_file_facts.len(),
        dependency_count: dependency_facts.len(),
        preprocessor_fact_count: preprocessor_facts.len(),
        ast_declaration_count: declaration_facts.len(),
        diagnostic_count: diagnostic_facts.len(),
        outputs: outputs.clone(),
        limitations,
    };

    write_pretty_json(&outputs.manifest, &manifest)?;

    Ok(CompilerFactDumpOutput { manifest, outputs })
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CompilerFactDumpOutput {
    pub manifest: CompilerFactManifest,
    pub outputs: CompilerFactOutputPaths,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CompilerFactManifest {
    pub schema_version: u32,
    pub project_root: PathBuf,
    pub compile_db_path: PathBuf,
    pub out_dir: PathBuf,
    pub libclang_path: Option<PathBuf>,
    pub libclang_version: Option<String>,
    pub collect_clang_facts: bool,
    pub include_system_headers: bool,
    pub translation_unit_count: usize,
    pub source_file_count: usize,
    pub dependency_count: usize,
    pub preprocessor_fact_count: usize,
    pub ast_declaration_count: usize,
    pub diagnostic_count: usize,
    pub outputs: CompilerFactOutputPaths,
    pub limitations: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CompilerFactOutputPaths {
    pub manifest: PathBuf,
    pub translation_units: PathBuf,
    pub source_files: PathBuf,
    pub dependencies: PathBuf,
    pub preprocessor_facts: PathBuf,
    pub ast_declarations: PathBuf,
    pub diagnostics: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TranslationUnitFact {
    pub tu_id: usize,
    pub path: PathBuf,
    pub working_dir: PathBuf,
    pub compiler_executable: String,
    pub compiler_family: CompilerFamily,
    pub arguments_sha256: String,
    pub output: Option<PathBuf>,
    pub collector: String,
    pub collection_status: CollectionStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SourceFileFact {
    pub path: PathBuf,
    pub relative_path: Option<PathBuf>,
    pub kind: SourceKind,
    pub sha256: String,
    pub bytes: usize,
    pub lines: usize,
    pub owning_tu_ids: Vec<usize>,
    pub collector: String,
    pub collection_status: CollectionStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DependencyFact {
    pub tu_id: usize,
    pub translation_unit: PathBuf,
    pub dependency: PathBuf,
    pub dependency_kind: SourceKind,
    pub collector: String,
    pub collection_status: CollectionStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PreprocessorFact {
    pub tu_id: usize,
    pub kind: PreprocessorFactKind,
    pub name: Option<String>,
    pub path: PathBuf,
    pub relative_path: Option<PathBuf>,
    pub range: SourceRangeFact,
    pub included_path: Option<PathBuf>,
    pub included_relative_path: Option<PathBuf>,
    pub collector: String,
    pub collection_status: CollectionStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AstDeclarationFact {
    pub tu_id: usize,
    pub kind: String,
    pub usr: Option<String>,
    pub name: Option<String>,
    pub display_name: Option<String>,
    pub qualified_name: Option<String>,
    pub is_definition: bool,
    pub type_spelling: Option<String>,
    pub path: PathBuf,
    pub relative_path: Option<PathBuf>,
    pub range: SourceRangeFact,
    pub collector: String,
    pub collection_status: CollectionStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiagnosticFact {
    pub tu_id: Option<usize>,
    pub severity: DiagnosticSeverity,
    pub category: Option<String>,
    pub message: String,
    pub path: Option<PathBuf>,
    pub relative_path: Option<PathBuf>,
    pub range: Option<SourceRangeFact>,
    pub collector: String,
    pub collection_status: CollectionStatus,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PreprocessorFactKind {
    IncludeDirective,
    MacroDefinition,
    MacroExpansion,
    MacroUndef,
    PreprocessingDirective,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CollectionStatus {
    Collected,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SourceRangeFact {
    pub start: SourcePositionFact,
    pub end: SourcePositionFact,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SourcePositionFact {
    pub line: u32,
    pub column: u32,
    pub offset: u32,
}

#[derive(Debug)]
pub enum CompilerFactError {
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

impl fmt::Display for CompilerFactError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CompilerFactError::Io { path, source } => {
                write!(
                    f,
                    "failed to write compiler facts {}: {}",
                    path.display(),
                    source
                )
            }
            CompilerFactError::Json { path, source } => {
                write!(
                    f,
                    "failed to serialize compiler facts {}: {}",
                    path.display(),
                    source
                )
            }
            CompilerFactError::CompileDb(source) => write!(f, "{}", source),
            CompilerFactError::LibclangUnavailable(message) => {
                write!(f, "libclang unavailable: {message}")
            }
        }
    }
}

impl Error for CompilerFactError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            CompilerFactError::Io { source, .. } => Some(source),
            CompilerFactError::Json { source, .. } => Some(source),
            CompilerFactError::CompileDb(source) => Some(source),
            CompilerFactError::LibclangUnavailable(_) => None,
        }
    }
}

impl From<CompileDbError> for CompilerFactError {
    fn from(source: CompileDbError) -> Self {
        Self::CompileDb(source)
    }
}

struct LibclangFactRequest<'a> {
    project_root: &'a Path,
    compile_db_dir: &'a Path,
    units: &'a [TranslationUnit],
    libclang_path: Option<&'a Path>,
}

struct LibclangFactOutput {
    version: Option<String>,
    preprocessor_facts: Vec<PreprocessorFact>,
    declaration_facts: Vec<AstDeclarationFact>,
    diagnostic_facts: Vec<DiagnosticFact>,
    tu_statuses: BTreeMap<usize, CollectionStatus>,
}

fn collect_libclang_facts(
    request: LibclangFactRequest<'_>,
) -> Result<LibclangFactOutput, CompilerFactError> {
    if let Some(path) = request.libclang_path {
        if !path.exists() {
            return Err(CompilerFactError::LibclangUnavailable(format!(
                "explicit libclang path does not exist: {}",
                path.display()
            )));
        }
        std::env::set_var("LIBCLANG_PATH", path);
    }

    let clang = Clang::new().map_err(CompilerFactError::LibclangUnavailable)?;
    let version = Some(clang::get_version());
    let index = Index::new(&clang, false, false);
    let mut preprocessor_facts = Vec::new();
    let mut declaration_facts = Vec::new();
    let mut diagnostic_facts = Vec::new();
    let mut tu_statuses = BTreeMap::new();
    let current_dir = std::env::current_dir().map_err(|source| CompilerFactError::Io {
        path: PathBuf::from("."),
        source,
    })?;

    for unit in request.units {
        let parse_args = libclang_arguments(unit);
        let parse_result = with_current_dir(&unit.working_dir, || {
            index
                .parser(&unit.source_path)
                .arguments(&parse_args)
                .detailed_preprocessing_record(true)
                .keep_going(true)
                .parse()
        });
        let translation_unit = match parse_result {
            Ok(translation_unit) => translation_unit,
            Err(source) => {
                tu_statuses.insert(unit.index, CollectionStatus::Failed);
                diagnostic_facts.push(DiagnosticFact {
                    tu_id: Some(unit.index),
                    severity: DiagnosticSeverity::Error,
                    category: Some("libclang_parse_failed".to_string()),
                    message: format!("{source:?}"),
                    path: Some(unit.source_path.clone()),
                    relative_path: relative_path(request.project_root, &unit.source_path),
                    range: None,
                    collector: CLANG_COLLECTOR.to_string(),
                    collection_status: CollectionStatus::Failed,
                });
                continue;
            }
        };
        tu_statuses.insert(unit.index, CollectionStatus::Collected);

        for diagnostic in translation_unit.get_diagnostics() {
            if let Some(fact) = diagnostic_fact(
                unit.index,
                diagnostic,
                request.project_root,
                request.compile_db_dir,
            ) {
                diagnostic_facts.push(fact);
            }
        }

        let root = translation_unit.get_entity();
        root.visit_children(|entity, _parent| {
            if let Some(fact) = preprocessor_fact(
                unit.index,
                entity,
                request.project_root,
                request.compile_db_dir,
            ) {
                preprocessor_facts.push(fact);
            }

            if let Some(fact) = declaration_fact(
                unit.index,
                entity,
                request.project_root,
                request.compile_db_dir,
            ) {
                declaration_facts.push(fact);
            }

            EntityVisitResult::Recurse
        });
    }

    std::env::set_current_dir(current_dir).map_err(|source| CompilerFactError::Io {
        path: PathBuf::from("."),
        source,
    })?;

    Ok(LibclangFactOutput {
        version,
        preprocessor_facts,
        declaration_facts,
        diagnostic_facts,
        tu_statuses,
    })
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

fn translation_unit_facts(units: &[TranslationUnit]) -> Vec<TranslationUnitFact> {
    units
        .iter()
        .map(|unit| TranslationUnitFact {
            tu_id: unit.index,
            path: unit.source_path.clone(),
            working_dir: unit.working_dir.clone(),
            compiler_executable: unit.compiler.executable.clone(),
            compiler_family: unit.compiler.family,
            arguments_sha256: hash_arguments(&unit.arguments),
            output: unit.output.clone(),
            collector: SOURCE_COLLECTOR.to_string(),
            collection_status: CollectionStatus::Collected,
        })
        .collect()
}

fn merge_tu_statuses(
    mut facts: Vec<TranslationUnitFact>,
    statuses: BTreeMap<usize, CollectionStatus>,
) -> Vec<TranslationUnitFact> {
    for fact in &mut facts {
        if let Some(status) = statuses.get(&fact.tu_id) {
            if *status == CollectionStatus::Failed {
                fact.collection_status = CollectionStatus::Failed;
            }
        }
    }
    facts
}

fn source_file_facts(
    snapshot: &ProjectSourceSnapshot,
    source_path_to_tus: &BTreeMap<PathBuf, Vec<usize>>,
) -> Vec<SourceFileFact> {
    snapshot
        .snapshots
        .iter()
        .map(|source| SourceFileFact {
            path: source.path.clone(),
            relative_path: source.relative_path.clone(),
            kind: source.kind,
            sha256: source.sha256.clone(),
            bytes: source.bytes,
            lines: source.lines,
            owning_tu_ids: source
                .owning_translation_units
                .iter()
                .flat_map(|path| source_path_to_tus.get(path).cloned().unwrap_or_default())
                .collect(),
            collector: SOURCE_COLLECTOR.to_string(),
            collection_status: CollectionStatus::Collected,
        })
        .collect()
}

fn dependency_facts(
    snapshot: &ProjectSourceSnapshot,
    source_path_to_tus: &BTreeMap<PathBuf, Vec<usize>>,
) -> Vec<DependencyFact> {
    let source_kind_by_path = snapshot
        .snapshots
        .iter()
        .map(|source| (normalize_path(&source.path), source.kind))
        .collect::<BTreeMap<_, _>>();
    let mut facts = Vec::new();
    for scan in &snapshot.dependency_scans {
        let Some(tu_ids) = source_path_to_tus.get(&normalize_path(&scan.translation_unit)) else {
            continue;
        };
        for dependency in &scan.dependencies {
            let dependency = normalize_path(dependency);
            let Some(kind) = source_kind_by_path.get(&dependency).copied() else {
                continue;
            };
            for tu_id in tu_ids {
                facts.push(DependencyFact {
                    tu_id: *tu_id,
                    translation_unit: scan.translation_unit.clone(),
                    dependency: dependency.clone(),
                    dependency_kind: kind,
                    collector: "clang_dependency_scan".to_string(),
                    collection_status: CollectionStatus::Collected,
                });
            }
        }
    }
    facts
}

fn source_diagnostic_facts(
    snapshot: &ProjectSourceSnapshot,
    source_path_to_tus: &BTreeMap<PathBuf, Vec<usize>>,
) -> Vec<DiagnosticFact> {
    snapshot
        .diagnostics
        .iter()
        .map(|diagnostic| DiagnosticFact {
            tu_id: diagnostic
                .translation_unit
                .as_ref()
                .and_then(|path| source_path_to_tus.get(&normalize_path(path)))
                .and_then(|ids| ids.first().copied()),
            severity: diagnostic.severity,
            category: Some(diagnostic.kind.clone()),
            message: diagnostic.message.clone(),
            path: diagnostic.path.clone(),
            relative_path: diagnostic
                .path
                .as_ref()
                .and_then(|path| relative_path(&snapshot.project_root, path)),
            range: None,
            collector: SOURCE_COLLECTOR.to_string(),
            collection_status: CollectionStatus::Collected,
        })
        .collect()
}

fn source_path_to_tus(snapshot: &ProjectSourceSnapshot) -> BTreeMap<PathBuf, Vec<usize>> {
    let mut by_path = BTreeMap::new();
    for (index, scan) in snapshot.dependency_scans.iter().enumerate() {
        by_path
            .entry(normalize_path(&scan.translation_unit))
            .or_insert_with(Vec::new)
            .push(index);
    }
    for source in &snapshot.snapshots {
        for owner in &source.owning_translation_units {
            by_path
                .entry(normalize_path(owner))
                .or_insert_with(Vec::new);
        }
    }
    by_path
}

fn preprocessor_fact(
    tu_id: usize,
    entity: Entity<'_>,
    project_root: &Path,
    compile_db_dir: &Path,
) -> Option<PreprocessorFact> {
    let kind = match entity.get_kind() {
        EntityKind::InclusionDirective => PreprocessorFactKind::IncludeDirective,
        EntityKind::MacroDefinition => PreprocessorFactKind::MacroDefinition,
        EntityKind::MacroExpansion => PreprocessorFactKind::MacroExpansion,
        EntityKind::PreprocessingDirective => directive_kind(entity),
        _ => return None,
    };
    let range = entity.get_range()?;
    let path_range = path_range(range, project_root, compile_db_dir)?;
    let included_file = if entity.get_kind() == EntityKind::InclusionDirective {
        entity
            .get_file()
            .map(|file| normalize_path(file.get_path()))
    } else {
        None
    };
    let included_relative_path = included_file
        .as_ref()
        .and_then(|path| relative_path(project_root, path));
    let name = match kind {
        PreprocessorFactKind::MacroUndef => macro_undef_name(entity),
        _ => entity.get_name().or_else(|| entity.get_display_name()),
    };

    Some(PreprocessorFact {
        tu_id,
        kind,
        name,
        path: path_range.path,
        relative_path: path_range.relative_path,
        range: path_range.range,
        included_path: included_file,
        included_relative_path,
        collector: CLANG_COLLECTOR.to_string(),
        collection_status: CollectionStatus::Collected,
    })
}

fn declaration_fact(
    tu_id: usize,
    entity: Entity<'_>,
    project_root: &Path,
    compile_db_dir: &Path,
) -> Option<AstDeclarationFact> {
    if !entity.is_declaration() {
        return None;
    }
    match entity.get_kind() {
        EntityKind::TranslationUnit
        | EntityKind::UnexposedDecl
        | EntityKind::NamespaceRef
        | EntityKind::TemplateRef
        | EntityKind::TypeRef => return None,
        _ => {}
    }
    let range = entity.get_range()?;
    let path_range = path_range(range, project_root, compile_db_dir)?;
    let type_spelling = entity.get_type().map(|ty| ty.get_display_name());

    Some(AstDeclarationFact {
        tu_id,
        kind: format!("{:?}", entity.get_kind()),
        usr: entity.get_usr().map(|usr| usr.0),
        name: entity.get_name(),
        display_name: entity.get_display_name(),
        qualified_name: qualified_name(entity),
        is_definition: entity.is_definition(),
        type_spelling,
        path: path_range.path,
        relative_path: path_range.relative_path,
        range: path_range.range,
        collector: CLANG_COLLECTOR.to_string(),
        collection_status: CollectionStatus::Collected,
    })
}

fn diagnostic_fact(
    tu_id: usize,
    diagnostic: diagnostic::Diagnostic<'_>,
    project_root: &Path,
    compile_db_dir: &Path,
) -> Option<DiagnosticFact> {
    let location = diagnostic.get_location();
    let path_range = location_path_range(location, project_root, compile_db_dir).or_else(|| {
        diagnostic
            .get_ranges()
            .into_iter()
            .find_map(|range| path_range(range, project_root, compile_db_dir))
    });
    let severity = match diagnostic.get_severity() {
        diagnostic::Severity::Ignored | diagnostic::Severity::Note => DiagnosticSeverity::Info,
        diagnostic::Severity::Warning => DiagnosticSeverity::Warning,
        diagnostic::Severity::Error | diagnostic::Severity::Fatal => DiagnosticSeverity::Error,
    };

    Some(DiagnosticFact {
        tu_id: Some(tu_id),
        severity,
        category: None,
        message: diagnostic.get_text(),
        path: path_range.as_ref().map(|range| range.path.clone()),
        relative_path: path_range
            .as_ref()
            .and_then(|range| range.relative_path.clone()),
        range: path_range.map(|range| range.range),
        collector: CLANG_COLLECTOR.to_string(),
        collection_status: CollectionStatus::Collected,
    })
}

struct PathRange {
    path: PathBuf,
    relative_path: Option<PathBuf>,
    range: SourceRangeFact,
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
        range: SourceRangeFact {
            start: SourcePositionFact {
                line: start.line,
                column: start.column,
                offset: start.offset,
            },
            end: SourcePositionFact {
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
        range: SourceRangeFact {
            start: SourcePositionFact {
                line: location.line,
                column: location.column,
                offset: location.offset,
            },
            end: SourcePositionFact {
                line: location.line,
                column: location.column,
                offset: location.offset,
            },
        },
    })
}

fn directive_kind(entity: Entity<'_>) -> PreprocessorFactKind {
    let token_spelling = entity
        .get_range()
        .map(|range| {
            range
                .tokenize()
                .into_iter()
                .map(|token| token.get_spelling())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    if token_spelling.iter().any(|token| token == "undef") {
        PreprocessorFactKind::MacroUndef
    } else {
        PreprocessorFactKind::PreprocessingDirective
    }
}

fn macro_undef_name(entity: Entity<'_>) -> Option<String> {
    let tokens = entity
        .get_range()?
        .tokenize()
        .into_iter()
        .map(|token| token.get_spelling())
        .collect::<Vec<_>>();
    tokens
        .windows(2)
        .find_map(|window| (window[0] == "undef").then(|| window[1].clone()))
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

fn hash_arguments(arguments: &[String]) -> String {
    let mut hasher = Sha256::new();
    for argument in arguments {
        hasher.update(argument.as_bytes());
        hasher.update([0]);
    }
    format!("{:x}", hasher.finalize())
}

fn write_jsonl<T: Serialize>(path: &Path, values: &[T]) -> Result<(), CompilerFactError> {
    let file = File::create(path).map_err(|source| CompilerFactError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut writer = BufWriter::new(file);
    for value in values {
        serde_json::to_writer(&mut writer, value).map_err(|source| CompilerFactError::Json {
            path: path.to_path_buf(),
            source,
        })?;
        writer
            .write_all(b"\n")
            .map_err(|source| CompilerFactError::Io {
                path: path.to_path_buf(),
                source,
            })?;
    }
    Ok(())
}

fn write_pretty_json<T: Serialize>(path: &Path, value: &T) -> Result<(), CompilerFactError> {
    let json = serde_json::to_string_pretty(value).map_err(|source| CompilerFactError::Json {
        path: path.to_path_buf(),
        source,
    })?;
    fs::write(path, json).map_err(|source| CompilerFactError::Io {
        path: path.to_path_buf(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compile_db::parse_compile_database;
    use std::fs;

    #[test]
    fn libclang_arguments_drop_driver_output_and_source() {
        let source = PathBuf::from(r"C:\repo\src\main.cc");
        let unit = TranslationUnit {
            index: 0,
            source_path: source.clone(),
            working_dir: PathBuf::from(r"C:\repo\build"),
            compiler: crate::model::CompilerInvocation::from_arguments(&["clang++".to_string()]),
            arguments: vec![
                "clang++".to_string(),
                "-I../include".to_string(),
                "-std=c++17".to_string(),
                "-c".to_string(),
                "../src/main.cc".to_string(),
                "-o".to_string(),
                "main.o".to_string(),
            ],
            output: None,
        };

        let args = libclang_arguments(&unit);

        assert_eq!(args, ["-I../include", "-std=c++17"]);
    }

    #[test]
    fn source_only_dump_writes_jsonl_without_source_content() {
        let root = tempfile_dir("compiler-graph-lab-source-facts");
        let include = root.join("include");
        let source = root.join("src").join("main.cc");
        let header = include.join("a.hpp");
        fs::create_dir_all(source.parent().unwrap()).unwrap();
        fs::create_dir_all(&include).unwrap();
        fs::write(
            &source,
            "#include \"a.hpp\"\nint main() { return VALUE; }\n",
        )
        .unwrap();
        fs::write(&header, "#define VALUE 1\n").unwrap();
        let compile_db_path = root.join("compile_commands.json");
        fs::write(
            &compile_db_path,
            format!(
                r#"[{{"directory":"{}","file":"{}","arguments":["clang++","-I{}","-std=c++17","-c","{}"]}}]"#,
                slash(&root),
                slash(&source),
                slash(&include),
                slash(&source)
            ),
        )
        .unwrap();
        let out_dir = root.join("facts");

        let output = dump_compiler_facts(&CompilerFactDumpRequest {
            project_root: root.clone(),
            compile_db_path,
            out_dir: out_dir.clone(),
            libclang_path: None,
            collect_clang_facts: false,
        })
        .unwrap();

        assert_eq!(output.manifest.translation_unit_count, 1);
        assert_eq!(output.manifest.source_file_count, 2);
        assert_eq!(output.manifest.preprocessor_fact_count, 0);
        assert!(output.outputs.translation_units.is_file());
        assert!(output.outputs.source_files.is_file());
        let source_jsonl = fs::read_to_string(output.outputs.source_files).unwrap();
        assert!(source_jsonl.contains("\"sha256\""));
        assert!(!source_jsonl.contains("return VALUE"));
    }

    #[test]
    fn explicit_bad_libclang_path_is_error_when_clang_facts_requested() {
        let root = tempfile_dir("compiler-graph-lab-bad-libclang");
        let source = root.join("main.cc");
        fs::write(&source, "int main() { return 0; }\n").unwrap();
        let compile_db_path = root.join("compile_commands.json");
        fs::write(
            &compile_db_path,
            format!(
                r#"[{{"directory":"{}","file":"{}","arguments":["clang++","-std=c++17","-c","{}"]}}]"#,
                slash(&root),
                slash(&source),
                slash(&source)
            ),
        )
        .unwrap();

        let error = dump_compiler_facts(&CompilerFactDumpRequest {
            project_root: root.clone(),
            compile_db_path,
            out_dir: root.join("facts"),
            libclang_path: Some(root.join("missing-libclang.dll")),
            collect_clang_facts: true,
        })
        .unwrap_err();

        assert!(matches!(error, CompilerFactError::LibclangUnavailable(_)));
    }

    #[test]
    fn fixture_libclang_dump_collects_pp_declarations_and_diagnostics_when_available() {
        let Some(libclang_path) = default_libclang_path() else {
            return;
        };
        let root = tempfile_dir("compiler-graph-lab-libclang-facts");
        let include = root.join("include");
        let source_dir = root.join("src");
        fs::create_dir_all(&include).unwrap();
        fs::create_dir_all(&source_dir).unwrap();
        let source = source_dir.join("main.cc");
        let header = include.join("a.hpp");
        fs::write(
            &source,
            "#include \"a.hpp\"\n#define LOCAL_MACRO(x) value(x)\nnamespace ns { class Widget { public: int method(); }; }\nint main() { return LOCAL_MACRO(1); }\n",
        )
        .unwrap();
        fs::write(
            &header,
            "#pragma once\n#define HEADER_VALUE 7\ninline int value(int input) { return input + HEADER_VALUE; }\n",
        )
        .unwrap();
        let compile_db_path = root.join("compile_commands.json");
        let compile_db = format!(
            r#"[{{"directory":"{}","file":"{}","arguments":["clang++","-I{}","-std=c++17","-c","{}"]}}]"#,
            slash(&root),
            slash(&source),
            slash(&include),
            slash(&source)
        );
        fs::write(&compile_db_path, &compile_db).unwrap();
        let entries = parse_compile_database(&compile_db, &compile_db_path).unwrap();
        assert_eq!(entries.len(), 1);

        let output = dump_compiler_facts(&CompilerFactDumpRequest {
            project_root: root.clone(),
            compile_db_path,
            out_dir: root.join("facts"),
            libclang_path: Some(libclang_path),
            collect_clang_facts: true,
        })
        .unwrap();

        assert_eq!(output.manifest.translation_unit_count, 1);
        assert!(output.manifest.preprocessor_fact_count > 0);
        assert!(output.manifest.ast_declaration_count > 0);
        let pp = fs::read_to_string(output.outputs.preprocessor_facts).unwrap();
        let decls = fs::read_to_string(output.outputs.ast_declarations).unwrap();
        assert!(pp.contains("include_directive"));
        assert!(pp.contains("LOCAL_MACRO") || pp.contains("HEADER_VALUE"));
        assert!(decls.contains("Widget"));
        assert!(decls.contains("\"usr\""));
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

    fn slash(path: &Path) -> String {
        path.to_string_lossy().replace('\\', "/")
    }

    fn default_libclang_path() -> Option<PathBuf> {
        std::env::var_os("LIBCLANG_PATH")
            .map(PathBuf::from)
            .filter(|path| path.exists())
            .or_else(|| {
                let path = PathBuf::from(r"C:\Program Files\LLVM\bin\libclang.dll");
                path.is_file().then_some(path)
            })
    }
}
