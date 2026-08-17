use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LabRequest {
    pub project_root: PathBuf,
    pub compile_db_path: Option<PathBuf>,
    pub out_dir: Option<PathBuf>,
    pub include_system_headers: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CompileDbDiscovery {
    pub project_root: PathBuf,
    pub compile_db_path: Option<PathBuf>,
    pub searched: Vec<PathBuf>,
    pub found: bool,
    pub diagnostics: Vec<LabDiagnostic>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CompileCommandEntry {
    pub index: usize,
    pub directory: PathBuf,
    pub file: PathBuf,
    pub arguments: Vec<String>,
    pub command: Option<String>,
    pub output: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TranslationUnit {
    pub index: usize,
    pub source_path: PathBuf,
    pub working_dir: PathBuf,
    pub compiler: CompilerInvocation,
    pub arguments: Vec<String>,
    pub output: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CompilerInvocation {
    pub executable: String,
    pub family: CompilerFamily,
}

impl CompilerInvocation {
    pub fn from_arguments(arguments: &[String]) -> Self {
        let executable = arguments.first().cloned().unwrap_or_default();
        let executable_name = executable
            .replace('\\', "/")
            .rsplit('/')
            .next()
            .unwrap_or(&executable)
            .to_ascii_lowercase();
        let family = if executable_name.contains("clang-cl") {
            CompilerFamily::ClangCl
        } else if executable_name.contains("clang") {
            CompilerFamily::Clang
        } else if executable_name == "cl.exe" || executable_name == "cl" {
            CompilerFamily::Msvc
        } else if executable_name.contains("g++") || executable_name.contains("gcc") {
            CompilerFamily::Gcc
        } else {
            CompilerFamily::Unknown
        };

        Self { executable, family }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CompilerFamily {
    Clang,
    ClangCl,
    Msvc,
    Gcc,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DependencyScan {
    pub translation_unit: PathBuf,
    pub dependencies: Vec<PathBuf>,
    pub diagnostics: Vec<LabDiagnostic>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SourceSnapshot {
    pub path: PathBuf,
    pub relative_path: Option<PathBuf>,
    pub kind: SourceKind,
    pub sha256: String,
    pub bytes: usize,
    pub lines: usize,
    pub owning_translation_units: Vec<PathBuf>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    TranslationUnit,
    Header,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProjectSourceSnapshot {
    pub project_root: PathBuf,
    pub compile_db_path: PathBuf,
    pub translation_unit_count: usize,
    pub source_count: usize,
    pub header_count: usize,
    pub snapshots: Vec<SourceSnapshot>,
    pub dependency_scans: Vec<DependencyScan>,
    pub diagnostics: Vec<LabDiagnostic>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ScipCoverageReport {
    pub project_root: PathBuf,
    pub snapshot_path: PathBuf,
    pub scip_path: PathBuf,
    pub compiled_source_count: usize,
    pub compiled_translation_unit_count: usize,
    pub compiled_header_count: usize,
    pub scip_document_count: usize,
    pub covered_compiled_source_count: usize,
    pub missing_compiled_source_count: usize,
    pub extra_scip_document_count: usize,
    pub coverage_percent: f64,
    pub covered_compiled_sources: Vec<SourceCoverageEntry>,
    pub missing_compiled_sources: Vec<SourceCoverageEntry>,
    pub extra_scip_documents: Vec<ScipDocumentCoverageEntry>,
    pub diagnostics: Vec<LabDiagnostic>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SourceCoverageEntry {
    pub path: PathBuf,
    pub relative_path: Option<PathBuf>,
    pub kind: SourceKind,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScipDocumentCoverageEntry {
    pub relative_path: String,
    pub resolved_path: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LabDiagnostic {
    pub severity: DiagnosticSeverity,
    pub kind: String,
    pub message: String,
    pub path: Option<PathBuf>,
    pub translation_unit: Option<PathBuf>,
}

impl LabDiagnostic {
    pub fn warning(kind: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            severity: DiagnosticSeverity::Warning,
            kind: kind.into(),
            message: message.into(),
            path: None,
            translation_unit: None,
        }
    }

    pub fn error(kind: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            severity: DiagnosticSeverity::Error,
            kind: kind.into(),
            message: message.into(),
            path: None,
            translation_unit: None,
        }
    }

    pub fn with_path(mut self, path: PathBuf) -> Self {
        self.path = Some(path);
        self
    }

    pub fn with_translation_unit(mut self, path: PathBuf) -> Self {
        self.translation_unit = Some(path);
        self
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticSeverity {
    Info,
    Warning,
    Error,
}
