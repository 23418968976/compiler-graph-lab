use crate::compile_db::normalize_path;
use crate::compiler_facts::{
    AstDeclarationFact, CompilerFactManifest, DiagnosticFact, SourceFileFact,
};
use crate::model::{DiagnosticSeverity, LabDiagnostic, SourceKind};
use protobuf::Message;
use scip::types::{Index, SymbolRole};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

const MAX_EXAMPLES: usize = 200;

pub fn compare_facts_to_scip(
    manifest_path: impl AsRef<Path>,
    scip_path: impl AsRef<Path>,
    out_dir: impl AsRef<Path>,
) -> Result<FactsScipCompareOutput, FactsScipCompareError> {
    let manifest_path = normalize_path(manifest_path);
    let scip_path = normalize_path(scip_path);
    let out_dir = normalize_path(out_dir);
    fs::create_dir_all(&out_dir).map_err(|source| FactsScipCompareError::Io {
        path: out_dir.clone(),
        source,
    })?;

    let facts = load_compiler_facts(&manifest_path)?;
    let scip = load_scip_index(&facts.manifest.project_root, &scip_path)?;
    let report = build_facts_scip_report(manifest_path, scip_path, facts, scip);
    let outputs = FactsScipCompareOutputPaths {
        json: out_dir.join("facts_scip_compare.json"),
        markdown: out_dir.join("facts_scip_compare.md"),
    };

    write_json(&outputs.json, &report)?;
    fs::write(&outputs.markdown, render_facts_scip_markdown(&report)).map_err(|source| {
        FactsScipCompareError::Io {
            path: outputs.markdown.clone(),
            source,
        }
    })?;

    Ok(FactsScipCompareOutput { report, outputs })
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct FactsScipCompareOutput {
    pub report: FactsScipCompareReport,
    pub outputs: FactsScipCompareOutputPaths,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct FactsScipCompareOutputPaths {
    pub json: PathBuf,
    pub markdown: PathBuf,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct FactsScipCompareReport {
    pub project_root: PathBuf,
    pub compiler_fact_manifest_path: PathBuf,
    pub scip_path: PathBuf,
    pub source_file_count: usize,
    pub scip_document_count: usize,
    pub covered_source_file_count: usize,
    pub missing_source_file_count: usize,
    pub extra_scip_document_count: usize,
    pub source_coverage_percent: f64,
    pub compiler_definition_count: usize,
    pub comparable_compiler_definition_count: usize,
    pub scip_definition_count: usize,
    pub matched_definition_count: usize,
    pub line_name_matched_definition_count: usize,
    pub missing_definition_count: usize,
    pub definition_coverage_percent: f64,
    pub compiler_diagnostic_count: usize,
    pub supplement_candidates: SupplementCandidateSummary,
    pub compiler_definition_kinds: Vec<KindCount>,
    pub scip_definition_kinds: Vec<KindCount>,
    pub missing_source_files: Vec<SourceResidual>,
    pub extra_scip_documents: Vec<ScipDocumentResidual>,
    pub missing_definitions: Vec<DefinitionResidual>,
    pub diagnostics: Vec<LabDiagnostic>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct SupplementCandidateSummary {
    pub source_metadata_can_fill: usize,
    pub ast_declarations_can_fill_inventory: usize,
    pub diagnostics_can_fill_explicit_sidecar: usize,
    pub requires_reindex_or_symbol_bridge: usize,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct KindCount {
    pub kind: String,
    pub count: usize,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct SourceResidual {
    pub path: PathBuf,
    pub relative_path: Option<PathBuf>,
    pub kind: SourceKind,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ScipDocumentResidual {
    pub relative_path: String,
    pub resolved_path: PathBuf,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct DefinitionResidual {
    pub path: PathBuf,
    pub relative_path: Option<PathBuf>,
    pub kind: String,
    pub name: Option<String>,
    pub qualified_name: Option<String>,
    pub line: u32,
    pub column: u32,
    pub can_fill: ResidualFillClass,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ResidualFillClass {
    CompilerFactCanFillInventory,
    RequiresReindexOrSymbolBridge,
}

#[derive(Debug)]
pub enum FactsScipCompareError {
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    Json {
        path: PathBuf,
        source: serde_json::Error,
    },
    Protobuf {
        path: PathBuf,
        source: protobuf::Error,
    },
}

impl fmt::Display for FactsScipCompareError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FactsScipCompareError::Io { path, source } => {
                write!(f, "failed to read/write {}: {}", path.display(), source)
            }
            FactsScipCompareError::Json { path, source } => {
                write!(f, "failed to parse JSON {}: {}", path.display(), source)
            }
            FactsScipCompareError::Protobuf { path, source } => {
                write!(
                    f,
                    "failed to parse SCIP index {}: {}",
                    path.display(),
                    source
                )
            }
        }
    }
}

impl Error for FactsScipCompareError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            FactsScipCompareError::Io { source, .. } => Some(source),
            FactsScipCompareError::Json { source, .. } => Some(source),
            FactsScipCompareError::Protobuf { source, .. } => Some(source),
        }
    }
}

#[derive(Debug)]
struct CompilerFacts {
    manifest: CompilerFactManifest,
    source_files: Vec<SourceFileFact>,
    declarations: Vec<AstDeclarationFact>,
    diagnostics: Vec<DiagnosticFact>,
}

#[derive(Debug)]
struct ScipFacts {
    documents: Vec<ScipDocumentResidual>,
    definitions: Vec<ScipDefinitionFact>,
}

#[derive(Debug, Clone)]
struct ScipDefinitionFact {
    path: PathBuf,
    relative_path: String,
    symbol: String,
    display_name: Option<String>,
    kind: Option<String>,
    line: u32,
    column: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct DefinitionKey {
    path_key: String,
    line: u32,
    normalized_name: String,
}

fn build_facts_scip_report(
    manifest_path: PathBuf,
    scip_path: PathBuf,
    facts: CompilerFacts,
    scip: ScipFacts,
) -> FactsScipCompareReport {
    let source_by_path = facts
        .source_files
        .iter()
        .map(|source| (path_key(&source.path), source))
        .collect::<BTreeMap<_, _>>();
    let scip_docs_by_path = scip
        .documents
        .iter()
        .map(|doc| (path_key(&doc.resolved_path), doc))
        .collect::<BTreeMap<_, _>>();

    let missing_source_files = source_by_path
        .iter()
        .filter_map(|(key, source)| {
            (!scip_docs_by_path.contains_key(key)).then(|| SourceResidual {
                path: source.path.clone(),
                relative_path: source.relative_path.clone(),
                kind: source.kind,
            })
        })
        .take(MAX_EXAMPLES)
        .collect::<Vec<_>>();
    let extra_scip_documents = scip_docs_by_path
        .iter()
        .filter_map(|(key, doc)| (!source_by_path.contains_key(key)).then(|| (*doc).clone()))
        .take(MAX_EXAMPLES)
        .collect::<Vec<_>>();

    let compiler_definitions = comparable_compiler_definitions(&facts.declarations);
    let scip_definition_keys = scip
        .definitions
        .iter()
        .flat_map(scip_definition_keys)
        .collect::<BTreeSet<_>>();
    let compiler_definition_keys = compiler_definitions
        .iter()
        .filter_map(|definition| compiler_definition_key(definition))
        .collect::<BTreeSet<_>>();
    let matched_definition_count = compiler_definition_keys
        .intersection(&scip_definition_keys)
        .count();
    let line_name_matched_definition_count = matched_definition_count;

    let mut missing_definitions = Vec::new();
    let missing_definition_keys = compiler_definition_keys
        .difference(&scip_definition_keys)
        .cloned()
        .collect::<BTreeSet<_>>();
    for definition in &compiler_definitions {
        let Some(key) = compiler_definition_key(definition) else {
            continue;
        };
        if !missing_definition_keys.contains(&key) {
            continue;
        }
        if missing_definitions.len() < MAX_EXAMPLES {
            missing_definitions.push(DefinitionResidual {
                path: definition.path.clone(),
                relative_path: definition.relative_path.clone(),
                kind: definition.kind.clone(),
                name: definition.name.clone(),
                qualified_name: definition.qualified_name.clone(),
                line: definition.range.start.line,
                column: definition.range.start.column,
                can_fill: ResidualFillClass::CompilerFactCanFillInventory,
            });
        }
    }

    let source_file_count = source_by_path.len();
    let scip_document_count = scip_docs_by_path.len();
    let covered_source_file_count = source_by_path
        .keys()
        .filter(|key| scip_docs_by_path.contains_key(*key))
        .count();
    let missing_source_file_count = source_file_count.saturating_sub(covered_source_file_count);
    let extra_scip_document_count = scip_docs_by_path
        .keys()
        .filter(|key| !source_by_path.contains_key(*key))
        .count();
    let source_coverage_percent = percent(covered_source_file_count, source_file_count);
    let comparable_compiler_definition_count = compiler_definition_keys.len();
    let definition_coverage_percent = percent(
        matched_definition_count,
        comparable_compiler_definition_count,
    );
    let diagnostics = report_diagnostics(&facts, &scip);

    FactsScipCompareReport {
        project_root: facts.manifest.project_root,
        compiler_fact_manifest_path: manifest_path,
        scip_path,
        source_file_count,
        scip_document_count,
        covered_source_file_count,
        missing_source_file_count,
        extra_scip_document_count,
        source_coverage_percent,
        compiler_definition_count: facts
            .declarations
            .iter()
            .filter(|declaration| declaration.is_definition)
            .count(),
        comparable_compiler_definition_count,
        scip_definition_count: scip.definitions.len(),
        matched_definition_count,
        line_name_matched_definition_count,
        missing_definition_count: missing_definition_keys.len(),
        definition_coverage_percent,
        compiler_diagnostic_count: facts.diagnostics.len(),
        supplement_candidates: SupplementCandidateSummary {
            source_metadata_can_fill: missing_source_file_count,
            ast_declarations_can_fill_inventory: missing_definition_keys.len(),
            diagnostics_can_fill_explicit_sidecar: facts.diagnostics.len(),
            requires_reindex_or_symbol_bridge: missing_source_file_count
                + missing_definition_keys.len(),
        },
        compiler_definition_kinds: kind_counts(
            compiler_definitions.iter().map(|fact| fact.kind.as_str()),
        ),
        scip_definition_kinds: kind_counts(
            scip.definitions
                .iter()
                .map(|fact| fact.kind.as_deref().unwrap_or("unknown")),
        ),
        missing_source_files,
        extra_scip_documents,
        missing_definitions,
        diagnostics,
    }
}

fn load_compiler_facts(path: &Path) -> Result<CompilerFacts, FactsScipCompareError> {
    let manifest_text = fs::read_to_string(path).map_err(|source| FactsScipCompareError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let manifest: CompilerFactManifest =
        serde_json::from_str(&manifest_text).map_err(|source| FactsScipCompareError::Json {
            path: path.to_path_buf(),
            source,
        })?;
    let source_files = read_jsonl(&manifest.outputs.source_files)?;
    let declarations = read_jsonl(&manifest.outputs.ast_declarations)?;
    let diagnostics = read_jsonl(&manifest.outputs.diagnostics)?;

    Ok(CompilerFacts {
        manifest,
        source_files,
        declarations,
        diagnostics,
    })
}

fn load_scip_index(project_root: &Path, path: &Path) -> Result<ScipFacts, FactsScipCompareError> {
    let bytes = fs::read(path).map_err(|source| FactsScipCompareError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let index: Index =
        Message::parse_from_bytes(&bytes).map_err(|source| FactsScipCompareError::Protobuf {
            path: path.to_path_buf(),
            source,
        })?;

    let mut symbol_info = BTreeMap::new();
    for symbol in &index.external_symbols {
        symbol_info.insert(
            symbol.symbol.clone(),
            (
                (!symbol.display_name.is_empty()).then(|| symbol.display_name.clone()),
                Some(format!("{:?}", symbol.kind.enum_value_or_default())),
            ),
        );
    }
    for document in &index.documents {
        for symbol in &document.symbols {
            symbol_info.entry(symbol.symbol.clone()).or_insert_with(|| {
                (
                    (!symbol.display_name.is_empty()).then(|| symbol.display_name.clone()),
                    Some(format!("{:?}", symbol.kind.enum_value_or_default())),
                )
            });
        }
    }

    let mut documents = Vec::new();
    let mut definitions = Vec::new();
    for document in index.documents {
        if document.relative_path.trim().is_empty() {
            continue;
        }
        let relative_path = normalize_scip_relative_path(&document.relative_path);
        let resolved_path = resolve_scip_document_path(project_root, &relative_path);
        documents.push(ScipDocumentResidual {
            relative_path: relative_path.clone(),
            resolved_path: resolved_path.clone(),
        });

        for occurrence in document.occurrences {
            if occurrence.symbol.is_empty() {
                continue;
            }
            if occurrence.symbol_roles & (SymbolRole::Definition as i32) == 0 {
                continue;
            }
            let Some((line, column)) = parse_scip_start(&occurrence.range) else {
                continue;
            };
            let info = symbol_info.get(&occurrence.symbol);
            definitions.push(ScipDefinitionFact {
                path: resolved_path.clone(),
                relative_path: relative_path.clone(),
                symbol: occurrence.symbol,
                display_name: info.and_then(|(display_name, _)| display_name.clone()),
                kind: info.and_then(|(_, kind)| kind.clone()),
                line,
                column,
            });
        }
    }
    documents.sort_by(|left, right| left.relative_path.cmp(&right.relative_path));
    definitions.sort_by(|left, right| {
        left.relative_path
            .cmp(&right.relative_path)
            .then(left.line.cmp(&right.line))
            .then(left.column.cmp(&right.column))
            .then(left.symbol.cmp(&right.symbol))
    });

    Ok(ScipFacts {
        documents,
        definitions,
    })
}

fn comparable_compiler_definitions(
    declarations: &[AstDeclarationFact],
) -> Vec<&AstDeclarationFact> {
    declarations
        .iter()
        .filter(|declaration| declaration.is_definition)
        .filter(|declaration| {
            matches!(
                declaration.kind.as_str(),
                "ClassDecl"
                    | "ClassTemplate"
                    | "ClassTemplatePartialSpecialization"
                    | "Constructor"
                    | "ConversionFunction"
                    | "Destructor"
                    | "EnumConstantDecl"
                    | "EnumDecl"
                    | "FieldDecl"
                    | "FunctionDecl"
                    | "FunctionTemplate"
                    | "Method"
                    | "StructDecl"
                    | "TypeAliasDecl"
                    | "TypeAliasTemplateDecl"
                    | "TypedefDecl"
                    | "UnionDecl"
                    | "VarDecl"
            )
        })
        .filter(|declaration| {
            declaration
                .name
                .as_deref()
                .is_some_and(|name| !name.is_empty())
        })
        .collect()
}

fn compiler_definition_key(declaration: &AstDeclarationFact) -> Option<DefinitionKey> {
    let name = declaration
        .display_name
        .as_deref()
        .or(declaration.name.as_deref())
        .map(normalize_definition_name)?;
    Some(DefinitionKey {
        path_key: path_key(&declaration.path),
        line: declaration.range.start.line,
        normalized_name: name,
    })
}

fn scip_definition_keys(definition: &ScipDefinitionFact) -> Vec<DefinitionKey> {
    let mut names = Vec::new();
    names.push(normalize_definition_name(&definition.symbol));
    if let Some(display_name) = &definition.display_name {
        names.push(normalize_definition_name(display_name));
    }
    names.sort();
    names.dedup();

    names
        .into_iter()
        .map(|normalized_name| DefinitionKey {
            path_key: path_key(&definition.path),
            line: definition.line + 1,
            normalized_name,
        })
        .collect()
}

fn normalize_definition_name(value: &str) -> String {
    let value = value
        .split(['/', '#', '.', ':', ' '])
        .filter(|part| part.chars().any(|ch| ch.is_alphanumeric() || ch == '_'))
        .last()
        .unwrap_or(value)
        .trim();
    let value = value.split('(').next().unwrap_or(value).trim();
    value
        .chars()
        .filter(|ch| ch.is_alphanumeric() || *ch == '_')
        .collect::<String>()
        .to_ascii_lowercase()
}

fn parse_scip_start(range: &[i32]) -> Option<(u32, u32)> {
    if !(range.len() == 3 || range.len() == 4) {
        return None;
    }
    let line = *range.first()?;
    let column = *range.get(1)?;
    if line < 0 || column < 0 {
        return None;
    }
    Some((line as u32, column as u32))
}

fn read_jsonl<T>(path: &Path) -> Result<Vec<T>, FactsScipCompareError>
where
    T: for<'de> Deserialize<'de>,
{
    let file = File::open(path).map_err(|source| FactsScipCompareError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut values = Vec::new();
    for line in BufReader::new(file).lines() {
        let line = line.map_err(|source| FactsScipCompareError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        if line.trim().is_empty() {
            continue;
        }
        values.push(
            serde_json::from_str(&line).map_err(|source| FactsScipCompareError::Json {
                path: path.to_path_buf(),
                source,
            })?,
        );
    }
    Ok(values)
}

fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<(), FactsScipCompareError> {
    let json =
        serde_json::to_string_pretty(value).map_err(|source| FactsScipCompareError::Json {
            path: path.to_path_buf(),
            source,
        })?;
    fs::write(path, json).map_err(|source| FactsScipCompareError::Io {
        path: path.to_path_buf(),
        source,
    })
}

fn render_facts_scip_markdown(report: &FactsScipCompareReport) -> String {
    let mut out = String::new();
    out.push_str("# Compiler Facts vs SCIP\n\n");
    out.push_str(&format!(
        "- Project root: `{}`\n",
        report.project_root.display()
    ));
    out.push_str(&format!(
        "- Compiler facts: `{}`\n",
        report.compiler_fact_manifest_path.display()
    ));
    out.push_str(&format!("- SCIP index: `{}`\n", report.scip_path.display()));
    out.push_str(&format!(
        "- Source coverage: {}/{} ({:.2}%)\n",
        report.covered_source_file_count, report.source_file_count, report.source_coverage_percent
    ));
    out.push_str(&format!(
        "- Definition line/name coverage: {}/{} ({:.2}%)\n",
        report.matched_definition_count,
        report.comparable_compiler_definition_count,
        report.definition_coverage_percent
    ));
    out.push_str(&format!(
        "- Compiler diagnostics: {}\n\n",
        report.compiler_diagnostic_count
    ));

    out.push_str("## Supplement Candidates\n\n");
    out.push_str(&format!(
        "- Source metadata can fill: {}\n",
        report.supplement_candidates.source_metadata_can_fill
    ));
    out.push_str(&format!(
        "- AST declaration inventory can fill: {}\n",
        report
            .supplement_candidates
            .ast_declarations_can_fill_inventory
    ));
    out.push_str(&format!(
        "- Diagnostics can fill explicit sidecar: {}\n",
        report
            .supplement_candidates
            .diagnostics_can_fill_explicit_sidecar
    ));
    out.push_str(&format!(
        "- Requires reindex or symbol bridge: {}\n\n",
        report
            .supplement_candidates
            .requires_reindex_or_symbol_bridge
    ));

    push_source_table(
        &mut out,
        "Missing Source Files",
        &report.missing_source_files,
    );
    push_scip_doc_table(
        &mut out,
        "Extra SCIP Documents",
        &report.extra_scip_documents,
    );
    push_definition_table(
        &mut out,
        "Missing Compiler Definitions",
        &report.missing_definitions,
    );

    if !report.diagnostics.is_empty() {
        out.push_str("## Diagnostics\n\n");
        out.push_str("| severity | kind | message |\n");
        out.push_str("| --- | --- | --- |\n");
        for diagnostic in &report.diagnostics {
            out.push_str(&format!(
                "| {} | `{}` | {} |\n",
                severity_label(diagnostic.severity),
                diagnostic.kind,
                escape_table(&diagnostic.message)
            ));
        }
    }

    out
}

fn push_source_table(out: &mut String, title: &str, values: &[SourceResidual]) {
    out.push_str(&format!("## {title}\n\n"));
    if values.is_empty() {
        out.push_str("None.\n\n");
        return;
    }
    out.push_str("| kind | path |\n");
    out.push_str("| --- | --- |\n");
    for value in values {
        out.push_str(&format!(
            "| {:?} | `{}` |\n",
            value.kind,
            value
                .relative_path
                .as_ref()
                .unwrap_or(&value.path)
                .display()
        ));
    }
    out.push('\n');
}

fn push_scip_doc_table(out: &mut String, title: &str, values: &[ScipDocumentResidual]) {
    out.push_str(&format!("## {title}\n\n"));
    if values.is_empty() {
        out.push_str("None.\n\n");
        return;
    }
    out.push_str("| SCIP path | resolved path |\n");
    out.push_str("| --- | --- |\n");
    for value in values {
        out.push_str(&format!(
            "| `{}` | `{}` |\n",
            escape_table(&value.relative_path),
            value.resolved_path.display()
        ));
    }
    out.push('\n');
}

fn push_definition_table(out: &mut String, title: &str, values: &[DefinitionResidual]) {
    out.push_str(&format!("## {title}\n\n"));
    if values.is_empty() {
        out.push_str("None.\n\n");
        return;
    }
    out.push_str("| kind | line | name | path | can fill |\n");
    out.push_str("| --- | ---: | --- | --- | --- |\n");
    for value in values {
        out.push_str(&format!(
            "| `{}` | {} | `{}` | `{}` | {:?} |\n",
            escape_table(&value.kind),
            value.line,
            escape_table(value.name.as_deref().unwrap_or("")),
            value
                .relative_path
                .as_ref()
                .unwrap_or(&value.path)
                .display(),
            value.can_fill
        ));
    }
    out.push('\n');
}

fn report_diagnostics(facts: &CompilerFacts, scip: &ScipFacts) -> Vec<LabDiagnostic> {
    let mut diagnostics = Vec::new();
    let duplicate_docs = duplicates(scip.documents.iter().map(|doc| doc.relative_path.as_str()));
    for path in duplicate_docs {
        diagnostics.push(LabDiagnostic::warning(
            "duplicate_scip_document",
            format!("SCIP document appears more than once: {path}"),
        ));
    }
    if facts.manifest.ast_declaration_count == 0 {
        diagnostics.push(LabDiagnostic::warning(
            "compiler_ast_declarations_empty",
            "compiler fact manifest has no AST declarations; run dump-facts without --source-only",
        ));
    }
    diagnostics
}

fn duplicates<'a>(values: impl Iterator<Item = &'a str>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut duplicates = BTreeSet::new();
    for value in values {
        if !seen.insert(value.to_string()) {
            duplicates.insert(value.to_string());
        }
    }
    duplicates.into_iter().collect()
}

fn kind_counts<'a>(values: impl Iterator<Item = &'a str>) -> Vec<KindCount> {
    let mut counts = BTreeMap::new();
    for value in values {
        *counts.entry(value.to_string()).or_insert(0) += 1;
    }
    counts
        .into_iter()
        .map(|(kind, count)| KindCount { kind, count })
        .collect()
}

fn percent(numerator: usize, denominator: usize) -> f64 {
    if denominator == 0 {
        0.0
    } else {
        (numerator as f64 * 100.0) / denominator as f64
    }
}

fn resolve_scip_document_path(project_root: &Path, relative_path: &str) -> PathBuf {
    let path = PathBuf::from(relative_path);
    let path = if path.is_absolute() {
        path
    } else {
        project_root.join(path)
    };
    normalize_path(path)
}

fn normalize_scip_relative_path(path: &str) -> String {
    path.replace('\\', "/").trim_start_matches("./").to_string()
}

fn path_key(path: &Path) -> String {
    let mut value = normalize_path(path).to_string_lossy().replace('\\', "/");
    while value.contains("//") {
        value = value.replace("//", "/");
    }
    if cfg!(windows) {
        value.to_ascii_lowercase()
    } else {
        value
    }
}

fn severity_label(severity: DiagnosticSeverity) -> &'static str {
    match severity {
        DiagnosticSeverity::Info => "info",
        DiagnosticSeverity::Warning => "warning",
        DiagnosticSeverity::Error => "error",
    }
}

fn escape_table(value: &str) -> String {
    value.replace('|', "\\|").replace('\n', "<br>")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compiler_facts::{
        CollectionStatus, CompilerFactOutputPaths, PreprocessorFactKind, SourcePositionFact,
        SourceRangeFact,
    };
    use scip::types::{Document, Occurrence, SymbolInformation, SymbolRole};

    #[test]
    fn report_matches_source_documents_and_definitions() {
        let root = PathBuf::from(r"C:\repo");
        let facts = CompilerFacts {
            manifest: manifest(&root),
            source_files: vec![source_file(
                &root,
                "src/main.cc",
                SourceKind::TranslationUnit,
            )],
            declarations: vec![declaration(
                &root,
                "src/main.cc",
                "FunctionDecl",
                "main",
                1,
                1,
            )],
            diagnostics: Vec::new(),
        };
        let scip = ScipFacts {
            documents: vec![ScipDocumentResidual {
                relative_path: "src/main.cc".to_string(),
                resolved_path: root.join("src/main.cc"),
            }],
            definitions: vec![ScipDefinitionFact {
                path: root.join("src/main.cc"),
                relative_path: "src/main.cc".to_string(),
                symbol: "local src/main.cc/main().".to_string(),
                display_name: Some("main()".to_string()),
                kind: Some("Function".to_string()),
                line: 0,
                column: 0,
            }],
        };

        let report = build_facts_scip_report(
            root.join("compiler_fact_manifest.json"),
            root.join("index.scip"),
            facts,
            scip,
        );

        assert_eq!(report.covered_source_file_count, 1);
        assert_eq!(report.missing_source_file_count, 0);
        assert_eq!(report.matched_definition_count, 1);
        assert_eq!(report.missing_definition_count, 0);
    }

    #[test]
    fn report_counts_missing_sources_and_definitions_as_supplement_candidates() {
        let root = PathBuf::from(r"C:\repo");
        let facts = CompilerFacts {
            manifest: manifest(&root),
            source_files: vec![
                source_file(&root, "src/main.cc", SourceKind::TranslationUnit),
                source_file(&root, "include/a.hpp", SourceKind::Header),
            ],
            declarations: vec![
                declaration(&root, "src/main.cc", "FunctionDecl", "main", 1, 1),
                declaration(&root, "include/a.hpp", "FunctionDecl", "helper", 2, 1),
            ],
            diagnostics: vec![DiagnosticFact {
                tu_id: Some(0),
                severity: DiagnosticSeverity::Warning,
                category: Some("warning".to_string()),
                message: "test diagnostic".to_string(),
                path: None,
                relative_path: None,
                range: None,
                collector: "test".to_string(),
                collection_status: CollectionStatus::Collected,
            }],
        };
        let scip = ScipFacts {
            documents: vec![ScipDocumentResidual {
                relative_path: "src/main.cc".to_string(),
                resolved_path: root.join("src/main.cc"),
            }],
            definitions: Vec::new(),
        };

        let report = build_facts_scip_report(
            root.join("compiler_fact_manifest.json"),
            root.join("index.scip"),
            facts,
            scip,
        );

        assert_eq!(report.missing_source_file_count, 1);
        assert_eq!(report.missing_definition_count, 2);
        assert_eq!(report.supplement_candidates.source_metadata_can_fill, 1);
        assert_eq!(
            report
                .supplement_candidates
                .ast_declarations_can_fill_inventory,
            2
        );
        assert_eq!(
            report
                .supplement_candidates
                .diagnostics_can_fill_explicit_sidecar,
            1
        );
    }

    #[test]
    fn load_scip_index_extracts_definition_occurrences() {
        let dir = tempfile_dir("compiler-graph-lab-facts-scip");
        let scip_path = dir.join("index.scip");
        let mut doc = Document::new();
        doc.relative_path = "src/main.cc".to_string();
        doc.occurrences = vec![occurrence("local src/main.cc/main().", vec![0, 0, 0, 4])];
        doc.symbols = vec![symbol_info(
            "local src/main.cc/main().",
            "main()",
            "Function",
        )];
        let mut index = Index::new();
        index.documents = vec![doc];
        fs::write(&scip_path, index.write_to_bytes().unwrap()).unwrap();

        let facts = load_scip_index(&dir, &scip_path).unwrap();

        assert_eq!(facts.documents.len(), 1);
        assert_eq!(facts.definitions.len(), 1);
        assert_eq!(
            facts.definitions[0].display_name,
            Some("main()".to_string())
        );
    }

    fn manifest(root: &Path) -> CompilerFactManifest {
        CompilerFactManifest {
            schema_version: 1,
            project_root: root.to_path_buf(),
            compile_db_path: root.join("compile_commands.json"),
            out_dir: root.join("facts"),
            libclang_path: None,
            libclang_version: None,
            collect_clang_facts: true,
            include_system_headers: false,
            translation_unit_count: 1,
            source_file_count: 1,
            dependency_count: 0,
            preprocessor_fact_count: 0,
            ast_declaration_count: 1,
            diagnostic_count: 0,
            outputs: CompilerFactOutputPaths {
                manifest: root.join("facts/compiler_fact_manifest.json"),
                translation_units: root.join("facts/translation_units.jsonl"),
                source_files: root.join("facts/source_files.jsonl"),
                dependencies: root.join("facts/dependencies.jsonl"),
                preprocessor_facts: root.join("facts/preprocessor_facts.jsonl"),
                ast_declarations: root.join("facts/ast_declarations.jsonl"),
                diagnostics: root.join("facts/diagnostics.jsonl"),
            },
            limitations: Vec::new(),
        }
    }

    fn source_file(root: &Path, relative_path: &str, kind: SourceKind) -> SourceFileFact {
        SourceFileFact {
            path: root.join(relative_path),
            relative_path: Some(PathBuf::from(relative_path)),
            kind,
            sha256: "0".repeat(64),
            bytes: 1,
            lines: 1,
            owning_tu_ids: vec![0],
            collector: "test".to_string(),
            collection_status: CollectionStatus::Collected,
        }
    }

    fn declaration(
        root: &Path,
        relative_path: &str,
        kind: &str,
        name: &str,
        line: u32,
        column: u32,
    ) -> AstDeclarationFact {
        AstDeclarationFact {
            tu_id: 0,
            kind: kind.to_string(),
            usr: Some(format!("c:@F@{name}#")),
            name: Some(name.to_string()),
            display_name: Some(format!("{name}()")),
            qualified_name: Some(name.to_string()),
            is_definition: true,
            type_spelling: Some("int ()".to_string()),
            path: root.join(relative_path),
            relative_path: Some(PathBuf::from(relative_path)),
            range: SourceRangeFact {
                start: SourcePositionFact {
                    line,
                    column,
                    offset: 0,
                },
                end: SourcePositionFact {
                    line,
                    column: column + 4,
                    offset: 4,
                },
            },
            collector: "test".to_string(),
            collection_status: CollectionStatus::Collected,
        }
    }

    fn occurrence(symbol: &str, range: Vec<i32>) -> Occurrence {
        let mut occurrence = Occurrence::new();
        occurrence.symbol = symbol.to_string();
        occurrence.range = range;
        occurrence.symbol_roles = SymbolRole::Definition as i32;
        occurrence
    }

    fn symbol_info(symbol: &str, display_name: &str, kind: &str) -> SymbolInformation {
        let mut info = SymbolInformation::new();
        info.symbol = symbol.to_string();
        info.display_name = display_name.to_string();
        info.kind = protobuf::EnumOrUnknown::from(match kind {
            "Function" => scip::types::symbol_information::Kind::Function,
            _ => scip::types::symbol_information::Kind::UnspecifiedKind,
        });
        info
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

    #[allow(dead_code)]
    fn _keep_preprocessor_fact_kind_referenced(kind: PreprocessorFactKind) -> PreprocessorFactKind {
        kind
    }
}
