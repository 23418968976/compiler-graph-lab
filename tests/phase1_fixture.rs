use compiler_graph_lab::clang_deps::scan_project_dependencies;
use compiler_graph_lab::compile_db::{parse_compile_database, translation_units};
use compiler_graph_lab::model::SourceKind;
use compiler_graph_lab::source_reader::build_project_source_snapshot;
use std::fs;
use std::path::PathBuf;

#[test]
fn fixture_snapshot_reads_translation_unit_and_nested_headers() {
    let root = tempfile_dir("compiler-graph-lab-fixture");
    let include = root.join("include");
    let src = root.join("src");
    fs::create_dir_all(&include).unwrap();
    fs::create_dir_all(&src).unwrap();
    let main = src.join("main.cc");
    let a = include.join("a.hpp");
    let b = include.join("b.hpp");
    fs::write(
        &main,
        "#include \"a.hpp\"\nint main() { return value(); }\n",
    )
    .unwrap();
    fs::write(
        &a,
        "#include \"b.hpp\"\ninline int value() { return nested(); }\n",
    )
    .unwrap();
    fs::write(&b, "inline int nested() { return 7; }\n").unwrap();

    let compile_db = format!(
        r#"[{{
          "directory": "{}",
          "file": "{}",
          "arguments": ["clang++", "-I{}", "-std=c++17", "-c", "{}"]
        }}]"#,
        slash(&root),
        slash(&main),
        slash(&include),
        slash(&main)
    );
    let compile_db_path = root.join("compile_commands.json");
    fs::write(&compile_db_path, &compile_db).unwrap();
    let entries = parse_compile_database(&compile_db, &compile_db_path).unwrap();
    let units = translation_units(&entries);
    let scans = scan_project_dependencies(&units);
    let snapshot = build_project_source_snapshot(&root, &compile_db_path, &units, &scans);

    assert_eq!(snapshot.translation_unit_count, 1);
    assert!(snapshot
        .snapshots
        .iter()
        .any(|source| source.path == main && source.kind == SourceKind::TranslationUnit));
    assert!(snapshot
        .snapshots
        .iter()
        .any(|source| source.path == a && source.kind == SourceKind::Header));
    assert!(snapshot
        .snapshots
        .iter()
        .any(|source| source.path == b && source.kind == SourceKind::Header));
    assert!(snapshot
        .snapshots
        .iter()
        .all(|source| source.sha256.len() == 64));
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

fn slash(path: &std::path::Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}
