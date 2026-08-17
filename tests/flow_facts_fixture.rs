use compiler_graph_lab::flow_facts::{dump_flow_facts, FlowFactDumpRequest, FlowToolRunner};
use std::fs;
use std::path::{Path, PathBuf};

#[test]
fn fixture_flow_dump_emits_intra_procedural_seed_facts() {
    let Some(_libclang_path) = default_libclang_path() else {
        return;
    };
    let Some(tool_path) = clang_flow_dump_binary() else {
        return;
    };
    let root = tempfile_dir("compiler-graph-lab-flow-fixture");
    let source = root.join("main.cc");
    fs::write(
        &source,
        r#"
struct Box { int value; };
int source() { return 1; }
int sink(int input) { return input; }
int main() {
    int a = source();
    int b = a;
    Box box;
    box.value = b;
    int c = sink(box.value);
    int *p = &c;
    return c;
}
"#,
    )
    .unwrap();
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
    let out_dir = root.join("flow");

    let output = dump_flow_facts(&FlowFactDumpRequest {
        project_root: root.clone(),
        compile_db_path,
        out_dir: out_dir.clone(),
        tool_runner: FlowToolRunner::Native,
        tool_path: Some(tool_path),
        wsl_tool_path: None,
    })
    .unwrap();

    assert_eq!(output.manifest.collector, "libclang_flow_seed_v1");
    assert_eq!(output.manifest.translation_unit_count, 1);
    assert_eq!(output.manifest.failed_translation_unit_count, 0);
    assert!(output.manifest.function_count >= 3);
    assert!(output.manifest.cfg_block_count >= output.manifest.function_count * 3);
    assert!(output.manifest.symbol_occurrence_count > 0);
    assert!(output.manifest.var_access_count > 0);
    assert!(output.manifest.call_fact_count > 0);
    assert!(output.manifest.flow_edge_count > 0);
    assert!(output
        .manifest
        .limitations
        .iter()
        .any(|limitation| limitation.contains("synthetic")));

    let functions = fs::read_to_string(out_dir.join("functions.jsonl")).unwrap();
    let cfg_blocks = fs::read_to_string(out_dir.join("cfg_blocks.jsonl")).unwrap();
    let occurrences = fs::read_to_string(out_dir.join("symbol_occurrences.jsonl")).unwrap();
    let accesses = fs::read_to_string(out_dir.join("var_accesses.jsonl")).unwrap();
    let edges = fs::read_to_string(out_dir.join("flow_edges.jsonl")).unwrap();

    assert!(functions.contains("main"));
    assert!(cfg_blocks.contains("\"synthetic\":true"));
    assert!(occurrences.contains("\"role\":\"read\""));
    assert!(occurrences.contains("\"role\":\"write\""));
    assert!(occurrences.contains("\"role\":\"return\""));
    assert!(accesses.contains("\"access_kind\":\"field_write\""));
    assert!(accesses.contains("\"access_kind\":\"address_taken\""));
    assert!(edges.contains("\"kind\":\"initializer\""));
    assert!(edges.contains("\"kind\":\"assignment\""));
    assert!(edges.contains("\"kind\":\"call_argument\""));
    assert!(edges.contains("\"kind\":\"return_value\""));
    assert!(edges.contains("\"kind\":\"field_access\""));
    assert!(edges.contains("\"kind\":\"conservative_escape\""));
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

fn clang_flow_dump_binary() -> Option<PathBuf> {
    if let Some(path) = option_env!("CARGO_BIN_EXE_clang-flow-dump") {
        return Some(PathBuf::from(path));
    }
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("target")
        .join("debug")
        .join(if cfg!(windows) {
            "clang-flow-dump.exe"
        } else {
            "clang-flow-dump"
        });
    path.is_file().then_some(path)
}
