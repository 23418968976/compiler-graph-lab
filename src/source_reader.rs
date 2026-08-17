use crate::compile_db::normalize_path;
use crate::model::{
    DependencyScan, LabDiagnostic, ProjectSourceSnapshot, SourceKind, SourceSnapshot,
    TranslationUnit,
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

pub fn build_project_source_snapshot(
    project_root: impl AsRef<Path>,
    compile_db_path: impl AsRef<Path>,
    units: &[TranslationUnit],
    scans: &[DependencyScan],
) -> ProjectSourceSnapshot {
    let project_root = normalize_path(project_root);
    let compile_db_path = normalize_path(compile_db_path);
    let compile_db_dir = compile_db_path
        .parent()
        .map(normalize_path)
        .unwrap_or_else(|| PathBuf::from("."));
    let mut diagnostics = Vec::new();
    let mut source_index: BTreeMap<PathBuf, SourceAccumulator> = BTreeMap::new();

    for unit in units {
        insert_source(
            &mut source_index,
            unit.source_path.clone(),
            SourceKind::TranslationUnit,
            unit.source_path.clone(),
        );
    }

    for scan in scans {
        diagnostics.extend(scan.diagnostics.clone());
        for dependency in &scan.dependencies {
            if !is_dependency_in_source_scope(&project_root, &compile_db_dir, dependency) {
                continue;
            }
            insert_source(
                &mut source_index,
                dependency.clone(),
                SourceKind::Header,
                scan.translation_unit.clone(),
            );
        }
    }

    let mut snapshots = Vec::new();
    for (path, accumulator) in source_index {
        match read_source_snapshot(&project_root, path.clone(), accumulator) {
            Ok(snapshot) => snapshots.push(snapshot),
            Err(diagnostic) => diagnostics.push(diagnostic),
        }
    }

    snapshots.sort_by(|left, right| {
        left.kind
            .cmp(&right.kind)
            .then_with(|| left.path.cmp(&right.path))
    });

    let translation_unit_count = units.len();
    let header_count = snapshots
        .iter()
        .filter(|snapshot| snapshot.kind == SourceKind::Header)
        .count();
    let source_count = snapshots.len();

    ProjectSourceSnapshot {
        project_root,
        compile_db_path,
        translation_unit_count,
        source_count,
        header_count,
        snapshots,
        dependency_scans: scans.to_vec(),
        diagnostics,
    }
}

fn is_dependency_in_source_scope(
    project_root: &Path,
    compile_db_dir: &Path,
    dependency: &Path,
) -> bool {
    let dependency = normalize_path(dependency);
    dependency.starts_with(project_root) || dependency.starts_with(compile_db_dir)
}

fn insert_source(
    source_index: &mut BTreeMap<PathBuf, SourceAccumulator>,
    path: PathBuf,
    kind: SourceKind,
    owning_tu: PathBuf,
) {
    let path = normalize_path(path);
    let entry = source_index
        .entry(path)
        .or_insert_with(|| SourceAccumulator {
            kind,
            owning_tus: BTreeSet::new(),
        });
    if kind < entry.kind {
        entry.kind = kind;
    }
    entry.owning_tus.insert(normalize_path(owning_tu));
}

fn read_source_snapshot(
    project_root: &Path,
    path: PathBuf,
    accumulator: SourceAccumulator,
) -> Result<SourceSnapshot, LabDiagnostic> {
    let bytes = fs::read(&path).map_err(|source| {
        LabDiagnostic::warning(
            "source_read_failed",
            format!("failed to read source {}: {source}", path.display()),
        )
        .with_path(path.clone())
    })?;

    let sha256 = format!("{:x}", Sha256::digest(&bytes));
    let lines = count_lines(&bytes);
    let relative_path = path.strip_prefix(project_root).ok().map(PathBuf::from);
    let owning_translation_units = accumulator.owning_tus.into_iter().collect();

    Ok(SourceSnapshot {
        path,
        relative_path,
        kind: accumulator.kind,
        sha256,
        bytes: bytes.len(),
        lines,
        owning_translation_units,
    })
}

fn count_lines(bytes: &[u8]) -> usize {
    if bytes.is_empty() {
        return 0;
    }
    let newline_count = bytes.iter().filter(|byte| **byte == b'\n').count();
    if bytes.ends_with(b"\n") {
        newline_count
    } else {
        newline_count + 1
    }
}

#[derive(Debug)]
struct SourceAccumulator {
    kind: SourceKind,
    owning_tus: BTreeSet<PathBuf>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_sources_and_hashes_without_content() {
        let dir = tempfile_dir("compiler-graph-lab-source-reader");
        let main = dir.join("main.cc");
        let header = dir.join("include").join("a.hpp");
        fs::create_dir_all(header.parent().unwrap()).unwrap();
        fs::write(
            &main,
            b"#include \"include/a.hpp\"\nint main() { return VALUE; }\n",
        )
        .unwrap();
        fs::write(&header, b"#define VALUE 0\n").unwrap();

        let units = vec![TranslationUnit {
            index: 0,
            source_path: main.clone(),
            working_dir: dir.clone(),
            compiler: crate::model::CompilerInvocation::from_arguments(&["clang++".to_string()]),
            arguments: vec!["clang++".to_string(), main.to_string_lossy().into_owned()],
            output: None,
        }];
        let scans = vec![DependencyScan {
            translation_unit: main.clone(),
            dependencies: vec![header.clone()],
            diagnostics: Vec::new(),
        }];

        let snapshot =
            build_project_source_snapshot(&dir, dir.join("compile_commands.json"), &units, &scans);

        assert_eq!(snapshot.source_count, 2);
        assert!(snapshot
            .snapshots
            .iter()
            .all(|source| source.sha256.len() == 64));
        assert!(snapshot
            .snapshots
            .iter()
            .any(|source| source.path == header
                && source.owning_translation_units == vec![main.clone()]));
    }

    #[test]
    fn duplicate_header_keeps_multiple_owners_once() {
        let dir = tempfile_dir("compiler-graph-lab-duplicate-header");
        let a = dir.join("a.cc");
        let b = dir.join("b.cc");
        let header = dir.join("shared.hpp");
        fs::write(&a, b"#include \"shared.hpp\"\n").unwrap();
        fs::write(&b, b"#include \"shared.hpp\"\n").unwrap();
        fs::write(&header, b"static const int value = 1;\n").unwrap();
        let units = [a.clone(), b.clone()]
            .into_iter()
            .enumerate()
            .map(|(index, path)| TranslationUnit {
                index,
                source_path: path.clone(),
                working_dir: dir.clone(),
                compiler: crate::model::CompilerInvocation::from_arguments(
                    &["clang++".to_string()],
                ),
                arguments: vec!["clang++".to_string(), path.to_string_lossy().into_owned()],
                output: None,
            })
            .collect::<Vec<_>>();
        let scans = vec![
            DependencyScan {
                translation_unit: a.clone(),
                dependencies: vec![header.clone()],
                diagnostics: Vec::new(),
            },
            DependencyScan {
                translation_unit: b.clone(),
                dependencies: vec![header.clone()],
                diagnostics: Vec::new(),
            },
        ];

        let snapshot =
            build_project_source_snapshot(&dir, dir.join("compile_commands.json"), &units, &scans);
        let header_snapshot = snapshot
            .snapshots
            .iter()
            .find(|source| source.path == header)
            .unwrap();

        assert_eq!(header_snapshot.owning_translation_units, vec![a, b]);
    }

    #[test]
    fn missing_source_is_diagnostic_not_panic() {
        let dir = tempfile_dir("compiler-graph-lab-missing-source");
        let missing = dir.join("missing.cc");
        let units = vec![TranslationUnit {
            index: 0,
            source_path: missing.clone(),
            working_dir: dir.clone(),
            compiler: crate::model::CompilerInvocation::from_arguments(&["clang++".to_string()]),
            arguments: vec![
                "clang++".to_string(),
                missing.to_string_lossy().into_owned(),
            ],
            output: None,
        }];

        let snapshot =
            build_project_source_snapshot(&dir, dir.join("compile_commands.json"), &units, &[]);

        assert_eq!(snapshot.source_count, 0);
        assert!(snapshot
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind == "source_read_failed"));
    }

    #[test]
    fn excludes_dependencies_outside_project_and_build_scope() {
        let dir = tempfile_dir("compiler-graph-lab-system-header-filter");
        let build_dir = dir.join("build");
        let main = dir.join("main.cc");
        let local_header = dir.join("include").join("a.hpp");
        let generated_header = build_dir.join("generated.hpp");
        let system_header = PathBuf::from(r"C:\Program Files\LLVM\include\stddef.h");
        fs::create_dir_all(local_header.parent().unwrap()).unwrap();
        fs::create_dir_all(&build_dir).unwrap();
        fs::write(&main, b"#include \"include/a.hpp\"\n").unwrap();
        fs::write(&local_header, b"#define LOCAL 1\n").unwrap();
        fs::write(&generated_header, b"#define GENERATED 1\n").unwrap();
        let units = vec![TranslationUnit {
            index: 0,
            source_path: main.clone(),
            working_dir: dir.clone(),
            compiler: crate::model::CompilerInvocation::from_arguments(&["clang++".to_string()]),
            arguments: vec!["clang++".to_string(), main.to_string_lossy().into_owned()],
            output: None,
        }];
        let scans = vec![DependencyScan {
            translation_unit: main.clone(),
            dependencies: vec![
                local_header.clone(),
                generated_header.clone(),
                system_header,
            ],
            diagnostics: Vec::new(),
        }];

        let snapshot = build_project_source_snapshot(
            &dir,
            build_dir.join("compile_commands.json"),
            &units,
            &scans,
        );

        assert!(snapshot
            .snapshots
            .iter()
            .any(|source| source.path == local_header));
        assert!(snapshot
            .snapshots
            .iter()
            .any(|source| source.path == generated_header));
        assert!(!snapshot
            .snapshots
            .iter()
            .any(|source| source.path.to_string_lossy().contains("Program Files")));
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
