use crate::compile_db::normalize_path;
use crate::model::{
    LabDiagnostic, ProjectSourceSnapshot, ScipCoverageReport, ScipDocumentCoverageEntry,
    SourceCoverageEntry, SourceKind,
};
use protobuf::Message;
use scip::types::Index;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

pub fn compare_scip_coverage(
    project_root: impl AsRef<Path>,
    snapshot_path: impl AsRef<Path>,
    scip_path: impl AsRef<Path>,
) -> Result<ScipCoverageReport, ScipCompareError> {
    let project_root = normalize_path(project_root);
    let snapshot_path = normalize_path(snapshot_path);
    let scip_path = normalize_path(scip_path);
    let snapshot = load_snapshot(&snapshot_path)?;
    let scip_documents = load_scip_documents(&project_root, &scip_path)?;

    Ok(build_coverage_report(
        project_root,
        snapshot_path,
        scip_path,
        snapshot,
        scip_documents,
    ))
}

fn build_coverage_report(
    project_root: PathBuf,
    snapshot_path: PathBuf,
    scip_path: PathBuf,
    snapshot: ProjectSourceSnapshot,
    scip_documents: Vec<ScipDocumentCoverageEntry>,
) -> ScipCoverageReport {
    let mut compiled_by_key = BTreeMap::new();
    let mut duplicate_compiled_paths = BTreeSet::new();
    for source in &snapshot.snapshots {
        let entry = SourceCoverageEntry {
            path: normalize_path(&source.path),
            relative_path: source.relative_path.as_ref().map(normalize_path),
            kind: source.kind,
        };
        if compiled_by_key
            .insert(path_key(&entry.path), entry)
            .is_some()
        {
            duplicate_compiled_paths.insert(source.path.clone());
        }
    }

    let mut scip_by_key = BTreeMap::new();
    let mut duplicate_scip_documents = BTreeSet::new();
    for document in scip_documents {
        if scip_by_key
            .insert(path_key(&document.resolved_path), document.clone())
            .is_some()
        {
            duplicate_scip_documents.insert(document.relative_path);
        }
    }

    let mut covered_compiled_sources = Vec::new();
    let mut missing_compiled_sources = Vec::new();
    for (key, source) in &compiled_by_key {
        if scip_by_key.contains_key(key) {
            covered_compiled_sources.push(source.clone());
        } else {
            missing_compiled_sources.push(source.clone());
        }
    }

    let mut extra_scip_documents = Vec::new();
    for (key, document) in &scip_by_key {
        if !compiled_by_key.contains_key(key) {
            extra_scip_documents.push(document.clone());
        }
    }

    let compiled_source_count = compiled_by_key.len();
    let covered_compiled_source_count = covered_compiled_sources.len();
    let coverage_percent = if compiled_source_count == 0 {
        0.0
    } else {
        (covered_compiled_source_count as f64 * 100.0) / compiled_source_count as f64
    };

    let mut diagnostics = snapshot.diagnostics;
    for path in duplicate_compiled_paths {
        diagnostics.push(
            LabDiagnostic::warning(
                "duplicate_compiled_source",
                format!("compiled source appears more than once: {}", path.display()),
            )
            .with_path(path),
        );
    }
    for relative_path in duplicate_scip_documents {
        diagnostics.push(LabDiagnostic::warning(
            "duplicate_scip_document",
            format!("SCIP document appears more than once: {relative_path}"),
        ));
    }

    ScipCoverageReport {
        project_root,
        snapshot_path,
        scip_path,
        compiled_source_count,
        compiled_translation_unit_count: snapshot
            .snapshots
            .iter()
            .filter(|source| source.kind == SourceKind::TranslationUnit)
            .count(),
        compiled_header_count: snapshot
            .snapshots
            .iter()
            .filter(|source| source.kind == SourceKind::Header)
            .count(),
        scip_document_count: scip_by_key.len(),
        covered_compiled_source_count,
        missing_compiled_source_count: missing_compiled_sources.len(),
        extra_scip_document_count: extra_scip_documents.len(),
        coverage_percent,
        covered_compiled_sources,
        missing_compiled_sources,
        extra_scip_documents,
        diagnostics,
    }
}

fn load_snapshot(path: &Path) -> Result<ProjectSourceSnapshot, ScipCompareError> {
    let contents = fs::read_to_string(path).map_err(|source| ScipCompareError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    serde_json::from_str(&contents).map_err(|source| ScipCompareError::Json {
        path: path.to_path_buf(),
        source,
    })
}

fn load_scip_documents(
    project_root: &Path,
    scip_path: &Path,
) -> Result<Vec<ScipDocumentCoverageEntry>, ScipCompareError> {
    let bytes = fs::read(scip_path).map_err(|source| ScipCompareError::Io {
        path: scip_path.to_path_buf(),
        source,
    })?;
    let index: Index =
        Message::parse_from_bytes(&bytes).map_err(|source| ScipCompareError::Protobuf {
            path: scip_path.to_path_buf(),
            source,
        })?;

    let mut documents = Vec::new();
    for document in index.documents {
        if document.relative_path.trim().is_empty() {
            continue;
        }
        let relative_path = normalize_scip_relative_path(&document.relative_path);
        let resolved_path = resolve_scip_document_path(project_root, &relative_path);
        documents.push(ScipDocumentCoverageEntry {
            relative_path,
            resolved_path,
        });
    }
    documents.sort_by(|left, right| left.relative_path.cmp(&right.relative_path));
    Ok(documents)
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

#[derive(Debug)]
pub enum ScipCompareError {
    Io {
        path: PathBuf,
        source: io::Error,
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

impl std::fmt::Display for ScipCompareError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ScipCompareError::Io { path, source } => {
                write!(f, "failed to read {}: {}", path.display(), source)
            }
            ScipCompareError::Json { path, source } => {
                write!(f, "failed to parse snapshot {}: {}", path.display(), source)
            }
            ScipCompareError::Protobuf { path, source } => {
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

impl std::error::Error for ScipCompareError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ScipCompareError::Io { source, .. } => Some(source),
            ScipCompareError::Json { source, .. } => Some(source),
            ScipCompareError::Protobuf { source, .. } => Some(source),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{DiagnosticSeverity, SourceSnapshot};
    use scip::types::Document;

    #[test]
    fn coverage_reports_missing_and_extra_documents() {
        let root = PathBuf::from(r"C:\repo");
        let snapshot = snapshot_with_sources(
            &root,
            vec![
                source(&root, "src/main.cc", SourceKind::TranslationUnit),
                source(&root, "include/main.hpp", SourceKind::Header),
            ],
        );
        let documents = vec![
            scip_document(&root, "src/main.cc"),
            scip_document(&root, "src/unused.cc"),
        ];

        let report = build_coverage_report(
            root.clone(),
            root.join("source_snapshot.json"),
            root.join("index.scip"),
            snapshot,
            documents,
        );

        assert_eq!(report.compiled_source_count, 2);
        assert_eq!(report.scip_document_count, 2);
        assert_eq!(report.covered_compiled_source_count, 1);
        assert_eq!(report.missing_compiled_source_count, 1);
        assert_eq!(report.extra_scip_document_count, 1);
        assert_eq!(report.coverage_percent, 50.0);
        assert_eq!(
            report.missing_compiled_sources[0].relative_path,
            Some(PathBuf::from("include/main.hpp"))
        );
        assert_eq!(
            report.extra_scip_documents[0].relative_path,
            "src/unused.cc"
        );
    }

    #[test]
    fn coverage_normalizes_scip_backslashes() {
        let root = PathBuf::from(r"C:\repo");
        let snapshot = snapshot_with_sources(
            &root,
            vec![source(&root, "src/main.cc", SourceKind::TranslationUnit)],
        );
        let documents = vec![scip_document(&root, r"src\main.cc")];

        let report = build_coverage_report(
            root.clone(),
            root.join("source_snapshot.json"),
            root.join("index.scip"),
            snapshot,
            documents,
        );

        assert_eq!(report.covered_compiled_source_count, 1);
        assert!(report.missing_compiled_sources.is_empty());
        assert!(report.extra_scip_documents.is_empty());
    }

    #[test]
    fn compare_reads_real_scip_fixture() {
        let dir = tempfile_dir("compiler-graph-lab-scip-compare");
        let source_path = dir.join("src").join("main.cc");
        fs::create_dir_all(source_path.parent().unwrap()).unwrap();
        fs::write(&source_path, b"int main() { return 0; }\n").unwrap();

        let snapshot_path = dir.join("source_snapshot.json");
        let snapshot = snapshot_with_sources(
            &dir,
            vec![SourceSnapshot {
                path: source_path,
                relative_path: Some(PathBuf::from("src/main.cc")),
                kind: SourceKind::TranslationUnit,
                sha256: "0".repeat(64),
                bytes: 24,
                lines: 1,
                owning_translation_units: Vec::new(),
            }],
        );
        fs::write(
            &snapshot_path,
            serde_json::to_string_pretty(&snapshot).unwrap(),
        )
        .unwrap();

        let scip_path = dir.join("index.scip");
        let mut document = Document::new();
        document.relative_path = "src/main.cc".to_string();
        let mut index = Index::new();
        index.documents = vec![document];
        fs::write(&scip_path, index.write_to_bytes().unwrap()).unwrap();

        let report = compare_scip_coverage(&dir, &snapshot_path, &scip_path).unwrap();

        assert_eq!(report.covered_compiled_source_count, 1);
        assert_eq!(report.coverage_percent, 100.0);
    }

    #[test]
    fn duplicate_scip_documents_are_diagnostics_not_double_counted() {
        let root = PathBuf::from(r"C:\repo");
        let snapshot = snapshot_with_sources(
            &root,
            vec![source(&root, "src/main.cc", SourceKind::TranslationUnit)],
        );
        let documents = vec![
            scip_document(&root, "src/main.cc"),
            scip_document(&root, "src/main.cc"),
        ];

        let report = build_coverage_report(
            root.clone(),
            root.join("source_snapshot.json"),
            root.join("index.scip"),
            snapshot,
            documents,
        );

        assert_eq!(report.scip_document_count, 1);
        assert!(report
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind == "duplicate_scip_document"
                && diagnostic.severity == DiagnosticSeverity::Warning));
    }

    fn snapshot_with_sources(root: &Path, snapshots: Vec<SourceSnapshot>) -> ProjectSourceSnapshot {
        ProjectSourceSnapshot {
            project_root: root.to_path_buf(),
            compile_db_path: root.join("compile_commands.json"),
            translation_unit_count: snapshots
                .iter()
                .filter(|source| source.kind == SourceKind::TranslationUnit)
                .count(),
            source_count: snapshots.len(),
            header_count: snapshots
                .iter()
                .filter(|source| source.kind == SourceKind::Header)
                .count(),
            snapshots,
            dependency_scans: Vec::new(),
            diagnostics: Vec::new(),
        }
    }

    fn source(root: &Path, relative_path: &str, kind: SourceKind) -> SourceSnapshot {
        SourceSnapshot {
            path: root.join(relative_path),
            relative_path: Some(PathBuf::from(relative_path)),
            kind,
            sha256: "0".repeat(64),
            bytes: 1,
            lines: 1,
            owning_translation_units: Vec::new(),
        }
    }

    fn scip_document(root: &Path, relative_path: &str) -> ScipDocumentCoverageEntry {
        let normalized = normalize_scip_relative_path(relative_path);
        ScipDocumentCoverageEntry {
            resolved_path: resolve_scip_document_path(root, &normalized),
            relative_path: normalized,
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
