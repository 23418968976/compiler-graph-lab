use crate::model::{DiagnosticSeverity, ProjectSourceSnapshot, ScipCoverageReport, SourceKind};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

pub fn write_snapshot_reports(
    out_dir: impl AsRef<Path>,
    snapshot: &ProjectSourceSnapshot,
) -> Result<ReportOutputs, ReportError> {
    let out_dir = out_dir.as_ref();
    fs::create_dir_all(out_dir).map_err(|source| ReportError::Io {
        path: out_dir.to_path_buf(),
        source,
    })?;

    let json_path = out_dir.join("source_snapshot.json");
    let json = serde_json::to_string_pretty(snapshot).map_err(ReportError::Json)?;
    fs::write(&json_path, json).map_err(|source| ReportError::Io {
        path: json_path.clone(),
        source,
    })?;

    let markdown_path = out_dir.join("source_snapshot.md");
    fs::write(&markdown_path, render_snapshot_markdown(snapshot)).map_err(|source| {
        ReportError::Io {
            path: markdown_path.clone(),
            source,
        }
    })?;

    Ok(ReportOutputs {
        json_path,
        markdown_path,
    })
}

pub fn write_scip_coverage_reports(
    out_dir: impl AsRef<Path>,
    report: &ScipCoverageReport,
) -> Result<ReportOutputs, ReportError> {
    let out_dir = out_dir.as_ref();
    fs::create_dir_all(out_dir).map_err(|source| ReportError::Io {
        path: out_dir.to_path_buf(),
        source,
    })?;

    let json_path = out_dir.join("scip_coverage.json");
    let json = serde_json::to_string_pretty(report).map_err(ReportError::Json)?;
    fs::write(&json_path, json).map_err(|source| ReportError::Io {
        path: json_path.clone(),
        source,
    })?;

    let markdown_path = out_dir.join("scip_coverage.md");
    fs::write(&markdown_path, render_scip_coverage_markdown(report)).map_err(|source| {
        ReportError::Io {
            path: markdown_path.clone(),
            source,
        }
    })?;

    Ok(ReportOutputs {
        json_path,
        markdown_path,
    })
}

pub fn render_snapshot_markdown(snapshot: &ProjectSourceSnapshot) -> String {
    let mut out = String::new();
    out.push_str("# Compiler Source Snapshot\n\n");
    out.push_str(&format!(
        "- Project root: `{}`\n",
        snapshot.project_root.display()
    ));
    out.push_str(&format!(
        "- Compile DB: `{}`\n",
        snapshot.compile_db_path.display()
    ));
    out.push_str(&format!(
        "- Translation units: {}\n",
        snapshot.translation_unit_count
    ));
    out.push_str(&format!("- Sources read: {}\n", snapshot.source_count));
    out.push_str(&format!("- Headers read: {}\n", snapshot.header_count));
    out.push_str(&format!(
        "- Diagnostics: {}\n\n",
        snapshot.diagnostics.len()
    ));

    out.push_str("## Sources\n\n");
    out.push_str("| kind | bytes | lines | sha256 | path | owners |\n");
    out.push_str("| --- | ---: | ---: | --- | --- | --- |\n");
    for source in &snapshot.snapshots {
        let kind = match source.kind {
            SourceKind::TranslationUnit => "tu",
            SourceKind::Header => "header",
        };
        let path = source
            .relative_path
            .as_ref()
            .unwrap_or(&source.path)
            .display()
            .to_string();
        let owners = source
            .owning_translation_units
            .iter()
            .map(|owner| owner.display().to_string())
            .collect::<Vec<_>>()
            .join("<br>");
        out.push_str(&format!(
            "| {kind} | {} | {} | `{}` | `{}` | {} |\n",
            source.bytes, source.lines, source.sha256, path, owners
        ));
    }

    if !snapshot.diagnostics.is_empty() {
        out.push_str("\n## Diagnostics\n\n");
        out.push_str("| severity | kind | message | path | translation unit |\n");
        out.push_str("| --- | --- | --- | --- | --- |\n");
        for diagnostic in &snapshot.diagnostics {
            let severity = match diagnostic.severity {
                DiagnosticSeverity::Info => "info",
                DiagnosticSeverity::Warning => "warning",
                DiagnosticSeverity::Error => "error",
            };
            out.push_str(&format!(
                "| {severity} | `{}` | {} | `{}` | `{}` |\n",
                escape_markdown_table(&diagnostic.kind),
                escape_markdown_table(&diagnostic.message),
                diagnostic
                    .path
                    .as_ref()
                    .map(|path| path.display().to_string())
                    .unwrap_or_default(),
                diagnostic
                    .translation_unit
                    .as_ref()
                    .map(|path| path.display().to_string())
                    .unwrap_or_default()
            ));
        }
    }

    out
}

pub fn render_scip_coverage_markdown(report: &ScipCoverageReport) -> String {
    let mut out = String::new();
    out.push_str("# SCIP Coverage Report\n\n");
    out.push_str(&format!(
        "- Project root: `{}`\n",
        report.project_root.display()
    ));
    out.push_str(&format!(
        "- Source snapshot: `{}`\n",
        report.snapshot_path.display()
    ));
    out.push_str(&format!("- SCIP index: `{}`\n", report.scip_path.display()));
    out.push_str(&format!(
        "- Compiled sources: {} (translation units: {}, headers: {})\n",
        report.compiled_source_count,
        report.compiled_translation_unit_count,
        report.compiled_header_count
    ));
    out.push_str(&format!(
        "- SCIP documents: {}\n",
        report.scip_document_count
    ));
    out.push_str(&format!(
        "- Covered compiled sources: {}\n",
        report.covered_compiled_source_count
    ));
    out.push_str(&format!(
        "- Missing compiled sources: {}\n",
        report.missing_compiled_source_count
    ));
    out.push_str(&format!(
        "- Extra SCIP documents: {}\n",
        report.extra_scip_document_count
    ));
    out.push_str(&format!("- Coverage: {:.2}%\n", report.coverage_percent));
    out.push_str(&format!("- Diagnostics: {}\n\n", report.diagnostics.len()));

    out.push_str("## Missing Compiled Sources\n\n");
    if report.missing_compiled_sources.is_empty() {
        out.push_str("None.\n\n");
    } else {
        out.push_str("| kind | path |\n");
        out.push_str("| --- | --- |\n");
        for source in &report.missing_compiled_sources {
            out.push_str(&format!(
                "| {} | `{}` |\n",
                source_kind_label(source.kind),
                source
                    .relative_path
                    .as_ref()
                    .unwrap_or(&source.path)
                    .display()
            ));
        }
        out.push('\n');
    }

    out.push_str("## Extra SCIP Documents\n\n");
    if report.extra_scip_documents.is_empty() {
        out.push_str("None.\n\n");
    } else {
        out.push_str("| SCIP relative path | resolved path |\n");
        out.push_str("| --- | --- |\n");
        for document in &report.extra_scip_documents {
            out.push_str(&format!(
                "| `{}` | `{}` |\n",
                escape_markdown_table(&document.relative_path),
                document.resolved_path.display()
            ));
        }
        out.push('\n');
    }

    if !report.diagnostics.is_empty() {
        out.push_str("## Diagnostics\n\n");
        out.push_str("| severity | kind | message | path | translation unit |\n");
        out.push_str("| --- | --- | --- | --- | --- |\n");
        for diagnostic in &report.diagnostics {
            out.push_str(&format!(
                "| {} | `{}` | {} | `{}` | `{}` |\n",
                diagnostic_severity_label(diagnostic.severity),
                escape_markdown_table(&diagnostic.kind),
                escape_markdown_table(&diagnostic.message),
                diagnostic
                    .path
                    .as_ref()
                    .map(|path| path.display().to_string())
                    .unwrap_or_default(),
                diagnostic
                    .translation_unit
                    .as_ref()
                    .map(|path| path.display().to_string())
                    .unwrap_or_default()
            ));
        }
    }

    out
}

fn source_kind_label(kind: SourceKind) -> &'static str {
    match kind {
        SourceKind::TranslationUnit => "tu",
        SourceKind::Header => "header",
    }
}

fn diagnostic_severity_label(severity: DiagnosticSeverity) -> &'static str {
    match severity {
        DiagnosticSeverity::Info => "info",
        DiagnosticSeverity::Warning => "warning",
        DiagnosticSeverity::Error => "error",
    }
}

fn escape_markdown_table(value: &str) -> String {
    value.replace('|', "\\|").replace('\n', "<br>")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportOutputs {
    pub json_path: PathBuf,
    pub markdown_path: PathBuf,
}

#[derive(Debug)]
pub enum ReportError {
    Io { path: PathBuf, source: io::Error },
    Json(serde_json::Error),
}

impl std::fmt::Display for ReportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReportError::Io { path, source } => {
                write!(f, "failed to write report {}: {}", path.display(), source)
            }
            ReportError::Json(source) => write!(f, "failed to serialize report: {source}"),
        }
    }
}

impl std::error::Error for ReportError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ReportError::Io { source, .. } => Some(source),
            ReportError::Json(source) => Some(source),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ProjectSourceSnapshot, SourceSnapshot};

    #[test]
    fn markdown_does_not_include_source_content() {
        let snapshot = ProjectSourceSnapshot {
            project_root: PathBuf::from("repo"),
            compile_db_path: PathBuf::from("repo/compile_commands.json"),
            translation_unit_count: 1,
            source_count: 1,
            header_count: 0,
            snapshots: vec![SourceSnapshot {
                path: PathBuf::from("repo/main.cc"),
                relative_path: Some(PathBuf::from("main.cc")),
                kind: SourceKind::TranslationUnit,
                sha256: "a".repeat(64),
                bytes: 12,
                lines: 1,
                owning_translation_units: vec![PathBuf::from("repo/main.cc")],
            }],
            dependency_scans: Vec::new(),
            diagnostics: Vec::new(),
        };

        let markdown = render_snapshot_markdown(&snapshot);

        assert!(markdown.contains("main.cc"));
        assert!(markdown.contains(&"a".repeat(64)));
        assert!(!markdown.contains("int main"));
    }
}
