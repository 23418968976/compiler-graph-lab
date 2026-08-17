use compiler_graph_lab::reverse_compile::{
    verify_compile_graph, ReverseCompileReport, ReverseCompileRequest, ReverseCompileRunner,
};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[test]
fn reverse_compile_fixture_verifies_compile_graph_with_real_clang_when_available() {
    let Some(clang) = find_clangxx() else {
        return;
    };
    let root = tempfile_dir("compiler-graph-lab-reverse-compile");
    let before_files = collect_files(&root);
    let include_dir = root.join("include");
    let source_dir = root.join("src");
    fs::create_dir_all(&include_dir).unwrap();
    fs::create_dir_all(&source_dir).unwrap();
    fs::write(
        include_dir.join("local.hpp"),
        r#"
#pragma once
#ifndef VALUE
#error VALUE must be supplied by compile command
#endif
inline int local_value() { return VALUE; }
"#,
    )
    .unwrap();
    let source = source_dir.join("main.cc");
    fs::write(
        &source,
        r#"
#include "local.hpp"
int main() { return local_value(); }
"#,
    )
    .unwrap();
    let compile_db = root.join("compile_commands.json");
    fs::write(
        &compile_db,
        format!(
            r#"[{{"directory":"{}","file":"{}","arguments":["{}","-DVALUE=7","-I{}","-MMD","-MF","{}","-MJ","{}","-save-temps","-ftime-trace={}","--serialize-diagnostics","{}","-fdiagnostics-serialize-file={}","-c","{}","-o","{}"]}}]"#,
            slash(&root),
            slash(&source),
            slash(&clang),
            slash(&include_dir),
            slash(&root.join("main.d")),
            slash(&root.join("compile-command.json")),
            slash(&root.join("main.time-trace.json")),
            slash(&root.join("diag.dia")),
            slash(&root.join("diag2.dia")),
            slash(&source),
            slash(&root.join("main.o"))
        ),
    )
    .unwrap();

    let output = verify_compile_graph(&ReverseCompileRequest {
        project_root: root.clone(),
        compile_db_path: compile_db,
        out_dir: root.join("verify"),
        runner: ReverseCompileRunner::Native,
        compiler_override: None,
    })
    .unwrap();

    assert_clean_assurance_report(&output.report, 1);
    assert!(output.outputs.json.is_file());
    assert!(output.outputs.markdown.is_file());
    assert!(output.report.runs[0]
        .arguments
        .iter()
        .any(|arg| arg == "-fsyntax-only"));
    assert!(!output.report.runs[0]
        .arguments
        .iter()
        .any(|arg| arg == "-c"));
    assert_no_new_forbidden_artifacts(&root, &before_files);
}

#[test]
fn reverse_compile_fixture_verifies_clang_cl_style_when_available() {
    if !cfg!(windows) {
        return;
    }
    let Some(clang_cl) = find_clang_cl() else {
        return;
    };
    let root = tempfile_dir("compiler-graph-lab-reverse-compile-clang-cl");
    let before_files = collect_files(&root);
    let include_dir = root.join("include");
    let source_dir = root.join("src");
    fs::create_dir_all(&include_dir).unwrap();
    fs::create_dir_all(&source_dir).unwrap();
    fs::write(
        include_dir.join("local.hpp"),
        r#"
#pragma once
#ifndef VALUE
#error VALUE must be supplied by compile command
#endif
inline int local_value() { return VALUE; }
"#,
    )
    .unwrap();
    let source = source_dir.join("main.cc");
    fs::write(
        &source,
        r#"
#include "local.hpp"
int main() { return local_value(); }
"#,
    )
    .unwrap();
    let compile_db = root.join("compile_commands.json");
    fs::write(
        &compile_db,
        format!(
            r#"[{{"directory":"{}","file":"{}","arguments":["{}","/DVALUE=7","/I","{}","/c","{}","/Fo{}","/Fe{}","/Fd{}","/sourceDependencies","{}"]}}]"#,
            slash(&root),
            slash(&source),
            slash(&clang_cl),
            slash(&include_dir),
            slash(&source),
            slash(&root.join("main.obj")),
            slash(&root.join("app.exe")),
            slash(&root.join("vc.pdb")),
            slash(&root.join("source-dependencies.json"))
        ),
    )
    .unwrap();

    let output = verify_compile_graph(&ReverseCompileRequest {
        project_root: root.clone(),
        compile_db_path: compile_db,
        out_dir: root.join("verify"),
        runner: ReverseCompileRunner::Native,
        compiler_override: None,
    })
    .unwrap();

    assert_clean_assurance_report(&output.report, 1);
    let run = &output.report.runs[0];
    assert!(run
        .arguments
        .iter()
        .any(|arg| arg.eq_ignore_ascii_case("/Zs")));
    assert!(!run
        .arguments
        .iter()
        .any(|arg| arg.eq_ignore_ascii_case("/c")));
    assert!(!run
        .arguments
        .iter()
        .any(|arg| arg.to_ascii_lowercase().starts_with("/fo")));
    assert!(!run
        .arguments
        .iter()
        .any(|arg| arg.eq_ignore_ascii_case("/sourceDependencies")));
    assert_no_new_forbidden_artifacts(&root, &before_files);
}

fn find_clangxx() -> Option<PathBuf> {
    if let Some(path) = command_path("clang++") {
        return Some(path);
    }
    let windows_llvm = PathBuf::from(r"C:\Program Files\LLVM\bin\clang++.exe");
    windows_llvm.is_file().then_some(windows_llvm)
}

fn find_clang_cl() -> Option<PathBuf> {
    if let Some(path) = command_path("clang-cl") {
        return Some(path);
    }
    let windows_llvm = PathBuf::from(r"C:\Program Files\LLVM\bin\clang-cl.exe");
    windows_llvm.is_file().then_some(windows_llvm)
}

fn command_path(command: &str) -> Option<PathBuf> {
    let output = if cfg!(windows) {
        Command::new("where").arg(command).output().ok()?
    } else {
        Command::new("which").arg(command).output().ok()?
    };
    if !output.status.success() {
        return None;
    }
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(PathBuf::from)
        .find(|path| path.is_file())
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

fn assert_clean_assurance_report(report: &ReverseCompileReport, expected_tu_count: usize) {
    assert_eq!(report.translation_unit_count, expected_tu_count);
    assert_eq!(report.succeeded_count, expected_tu_count);
    assert_eq!(report.failed_count, 0);
    assert_eq!(report.skipped_count, 0);
    assert!(report.diagnostics.is_empty());
    for level in [
        "L0 compile_db_well_formed",
        "L1 command_sanitized",
        "L2 syntax_semantic_valid",
    ] {
        assert!(report.assurance_levels.iter().any(|actual| actual == level));
    }
    assert!(report.runs.iter().all(|run| run.trusted_compiler));
    assert!(report.runs.iter().all(|run| run.skip_reason.is_none()));
}

fn collect_files(root: &Path) -> BTreeSet<PathBuf> {
    let mut files = BTreeSet::new();
    collect_files_into(root, root, &mut files);
    files
}

fn collect_files_into(root: &Path, current: &Path, files: &mut BTreeSet<PathBuf>) {
    let Ok(entries) = fs::read_dir(current) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_files_into(root, &path, files);
        } else if let Ok(relative) = path.strip_prefix(root) {
            files.insert(relative.to_path_buf());
        }
    }
}

fn assert_no_new_forbidden_artifacts(root: &Path, before_files: &BTreeSet<PathBuf>) {
    let after_files = collect_files(root);
    let forbidden = after_files
        .difference(before_files)
        .filter(|path| is_forbidden_artifact(path))
        .cloned()
        .collect::<Vec<_>>();
    assert!(
        forbidden.is_empty(),
        "unexpected compile side-effect files: {:?}",
        forbidden
    );
}

fn is_forbidden_artifact(path: &Path) -> bool {
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let extension = path
        .extension()
        .and_then(|extension| extension.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    matches!(
        extension.as_str(),
        "o" | "obj" | "d" | "pch" | "dia" | "ii" | "i" | "s"
    ) || matches!(
        file_name.as_str(),
        "compile-command.json"
            | "deps.json"
            | "source-dependencies.json"
            | "main.time-trace.json"
            | "trace.json"
    ) || file_name.ends_with(".time-trace")
}
