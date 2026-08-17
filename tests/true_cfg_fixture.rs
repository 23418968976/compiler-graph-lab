use compiler_graph_lab::flow_facts::{
    dump_flow_facts, dump_flow_facts_with_options, FlowExecutionOptions, FlowFactDumpRequest,
    FlowToolRunner,
};
use serde_json::Value;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;

static WSL_TRUE_CFG_FIXTURE_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn wsl_clang_tooling_dump_emits_true_cfg_bound_flow() {
    let Some(tool_path) = wsl_true_cfg_tool() else {
        return;
    };
    let _guard = WSL_TRUE_CFG_FIXTURE_LOCK.lock().unwrap();
    let root = tempfile_dir("compiler-graph-lab-true-cfg-fixture");
    let source = root.join("main.cc");
    fs::write(
        &source,
        r#"
struct Box { int value; };
int passthrough(int input) { return input; }
int main(int seed) {
    int a = seed;
    int b = 0;
    if (a > 0) {
        b = a;
    } else {
        b = passthrough(a);
    }
    for (int i = 0; i < 2 && b < 10; ++i) {
        b += i;
    }
    switch (b) {
        case 1:
            b = b + seed;
            break;
        default:
            b = passthrough(b);
            break;
    }
    Box box;
    box.value = b;
    int c = passthrough(box.value);
    int *p = &c;
    return c;
}
"#,
    )
    .unwrap();
    let root_wsl = wslpath(&root).unwrap();
    let source_wsl = wslpath(&source).unwrap();
    let compile_db_path = root.join("compile_commands.json");
    fs::write(
        &compile_db_path,
        format!(
            r#"[{{"directory":"{}","file":"{}","arguments":["clang++-15","-std=c++17","-c","{}"]}}]"#,
            root_wsl, source_wsl, source_wsl
        ),
    )
    .unwrap();
    let out_dir = root.join("true-cfg");

    let output = dump_flow_facts(&FlowFactDumpRequest {
        project_root: root.clone(),
        compile_db_path,
        out_dir: out_dir.clone(),
        tool_runner: FlowToolRunner::Wsl,
        tool_path: None,
        wsl_tool_path: Some(tool_path),
    })
    .unwrap();

    assert_eq!(output.manifest.collector, "clang_tooling_true_cfg_v1");
    assert_eq!(output.manifest.translation_unit_count, 1);
    assert_eq!(output.manifest.failed_translation_unit_count, 0);
    assert!(output.manifest.cfg_block_count > output.manifest.function_count * 3);
    assert!(output.manifest.cfg_edge_count > 0);
    assert!(output.manifest.cfg_element_count > 0);
    assert!(output.manifest.flow_edge_count > 0);

    let cfg_blocks = fs::read_to_string(out_dir.join("cfg_blocks.jsonl")).unwrap();
    let cfg_edges = fs::read_to_string(out_dir.join("cfg_edges.jsonl")).unwrap();
    let cfg_elements = fs::read_to_string(out_dir.join("cfg_elements.jsonl")).unwrap();
    let flow_edges = fs::read_to_string(out_dir.join("flow_edges.jsonl")).unwrap();
    let accesses = fs::read_to_string(out_dir.join("var_accesses.jsonl")).unwrap();

    assert!(cfg_blocks.contains("\"synthetic\":false"));
    assert!(!cfg_blocks.contains("\"synthetic\":true"));
    assert!(cfg_edges.contains("\"kind\":\"successor\""));
    assert!(cfg_elements.contains("IfStmt"));
    assert!(cfg_elements.contains("ForStmt"));
    assert!(cfg_elements.contains("SwitchStmt"));
    assert!(flow_edges.contains("\"cfg_block_id\":"));
    assert!(flow_edges.contains("\"cfg_element_id\":"));
    assert!(!flow_edges.contains("\"cfg_block_id\":null"));
    assert!(!flow_edges.contains("\"cfg_element_id\":null"));
    assert!(flow_edges.contains("\"kind\":\"initializer\""));
    assert!(flow_edges.contains("\"kind\":\"assignment\""));
    assert!(flow_edges.contains("\"kind\":\"call_argument\""));
    assert!(flow_edges.contains("\"kind\":\"return_value\""));
    assert!(flow_edges.contains("\"kind\":\"field_access\""));
    assert!(flow_edges.contains("\"kind\":\"conservative_escape\""));
    assert!(accesses.contains("\"access_kind\":\"field_write\""));
    assert!(accesses.contains("\"access_kind\":\"address_taken\""));
}

#[test]
fn wsl_clang_tooling_shards_merge_and_resume_with_stable_tu_ids() {
    let Some(tool_path) = wsl_true_cfg_tool() else {
        return;
    };
    let _guard = WSL_TRUE_CFG_FIXTURE_LOCK.lock().unwrap();
    let root = tempfile_dir("compiler-graph-lab-true-cfg-shards");
    let first_source = root.join("first.cc");
    let second_source = root.join("second.cc");
    fs::write(&first_source, "int first(int x) { int y = x; return y; }").unwrap();
    fs::write(
        &second_source,
        "int second(int x) { int y = x + 1; return y; }",
    )
    .unwrap();
    let root_wsl = wslpath(&root).unwrap();
    let first_wsl = wslpath(&first_source).unwrap();
    let second_wsl = wslpath(&second_source).unwrap();
    let compile_db_path = root.join("compile_commands.json");
    fs::write(
        &compile_db_path,
        format!(
            r#"[{{"directory":"{root_wsl}","file":"{first_wsl}","arguments":["clang++-15","-std=c++17","-c","{first_wsl}"]}},{{"directory":"{root_wsl}","file":"{second_wsl}","arguments":["clang++-15","-std=c++17","-c","{second_wsl}"]}}]"#,
        ),
    )
    .unwrap();
    let out_dir = root.join("sharded");
    let request = FlowFactDumpRequest {
        project_root: root,
        compile_db_path,
        out_dir: out_dir.clone(),
        tool_runner: FlowToolRunner::Wsl,
        tool_path: None,
        wsl_tool_path: Some(tool_path),
    };

    let output = dump_flow_facts_with_options(
        &request,
        &FlowExecutionOptions {
            shard_size: Some(1),
            jobs: 2,
            resume: false,
            ..FlowExecutionOptions::default()
        },
    )
    .unwrap();

    assert_eq!(output.manifest.translation_unit_count, 2);
    assert_eq!(output.manifest.parsed_translation_unit_count, 2);
    let functions = fs::read_to_string(&output.outputs.functions).unwrap();
    let tu_ids = functions
        .lines()
        .map(|line| {
            serde_json::from_str::<Value>(line).unwrap()["tu_id"]
                .as_u64()
                .unwrap()
        })
        .collect::<HashSet<_>>();
    assert_eq!(tu_ids.len(), 2);
    let state_paths = (0..2)
        .map(|index| {
            out_dir
                .join("shards")
                .join(format!("shard-{index:05}"))
                .join("shard_state.json")
        })
        .collect::<Vec<_>>();
    let modified = state_paths
        .iter()
        .map(|path| fs::metadata(path).unwrap().modified().unwrap())
        .collect::<Vec<_>>();

    let resumed = dump_flow_facts_with_options(
        &request,
        &FlowExecutionOptions {
            shard_size: Some(1),
            jobs: 2,
            resume: true,
            ..FlowExecutionOptions::default()
        },
    )
    .unwrap();

    assert_eq!(resumed.manifest.translation_unit_count, 2);
    let resumed_modified = state_paths
        .iter()
        .map(|path| fs::metadata(path).unwrap().modified().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(resumed_modified, modified);
}

#[test]
fn wsl_sharded_summaries_resolve_direct_calls_across_translation_units() {
    let Some(tool_path) = wsl_true_cfg_tool() else {
        return;
    };
    let _guard = WSL_TRUE_CFG_FIXTURE_LOCK.lock().unwrap();
    let root = tempfile_dir("compiler-graph-lab-summary-cross-tu");
    let header = root.join("api.h");
    let callee = root.join("callee.cc");
    let caller = root.join("caller.cc");
    fs::write(&header, "int select_second(int first, int second);").unwrap();
    fs::write(
        &callee,
        "#include \"api.h\"\nint select_second(int first, int second) { return second; }",
    )
    .unwrap();
    fs::write(
        &caller,
        "#include \"api.h\"\nint wrapper(int selected, int ignored) { int result = select_second(ignored, selected); return result; }",
    )
    .unwrap();
    let root_wsl = wslpath(&root).unwrap();
    let callee_wsl = wslpath(&callee).unwrap();
    let caller_wsl = wslpath(&caller).unwrap();
    let compile_db_path = root.join("compile_commands.json");
    fs::write(
        &compile_db_path,
        format!(
            r#"[{{"directory":"{root_wsl}","file":"{callee_wsl}","arguments":["clang++-15","-std=c++17","-I","{root_wsl}","-c","{callee_wsl}"]}},{{"directory":"{root_wsl}","file":"{caller_wsl}","arguments":["clang++-15","-std=c++17","-I","{root_wsl}","-c","{caller_wsl}"]}}]"#,
        ),
    )
    .unwrap();
    let output = dump_flow_facts_with_options(
        &FlowFactDumpRequest {
            project_root: root,
            compile_db_path,
            out_dir: tempfile_dir("compiler-graph-lab-summary-cross-tu-out"),
            tool_runner: FlowToolRunner::Wsl,
            tool_path: None,
            wsl_tool_path: Some(tool_path),
        },
        &FlowExecutionOptions {
            shard_size: Some(1),
            jobs: 2,
            resume: false,
            ..FlowExecutionOptions::default()
        },
    )
    .unwrap();

    assert_eq!(output.manifest.function_summary_constraint_count, 2);
    assert_eq!(output.manifest.function_summary_count, 2);
    assert_eq!(output.manifest.call_binding_count, 1);
    let call_bindings = fs::read_to_string(&output.outputs.call_bindings)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(call_bindings.len(), 1);
    assert_eq!(
        call_bindings[0]["return_dependencies"],
        serde_json::json!(["param:1"])
    );
    assert_eq!(call_bindings[0]["fallback_reason"], Value::Null);
    assert_eq!(
        call_bindings[0]["instantiated_edge_ids"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let functions = fs::read_to_string(&output.outputs.functions)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect::<Vec<_>>();
    let summaries = fs::read_to_string(&output.outputs.function_summaries)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect::<Vec<_>>();
    let wrapper_usr = functions
        .iter()
        .find(|function| function["qualified_name"] == "wrapper")
        .and_then(|function| function["usr"].as_str())
        .unwrap();
    let wrapper = summaries
        .iter()
        .find(|summary| summary["function_usr"] == wrapper_usr)
        .unwrap();
    assert_eq!(
        wrapper["return_dependencies"],
        serde_json::json!(["param:0"])
    );
    assert_eq!(wrapper["unknown"], false);

    let occurrences = fs::read_to_string(&output.outputs.symbol_occurrences)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .map(|occurrence| {
            (
                occurrence["occurrence_id"].as_str().unwrap().to_string(),
                occurrence,
            )
        })
        .collect::<std::collections::HashMap<_, _>>();
    let summary_edges = fs::read_to_string(&output.outputs.flow_edges)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(|edge| edge["confidence"] == "interprocedural_summary")
        .collect::<Vec<_>>();
    assert!(summary_edges.iter().any(|edge| {
        let source = &occurrences[edge["from_occurrence_id"].as_str().unwrap()];
        let target = &occurrences[edge["to_occurrence_id"].as_str().unwrap()];
        source["target_name"] == "selected" && target["target_name"] == "__call_result"
    }));
    assert!(!summary_edges.iter().any(|edge| {
        let source = &occurrences[edge["from_occurrence_id"].as_str().unwrap()];
        let target = &occurrences[edge["to_occurrence_id"].as_str().unwrap()];
        source["target_name"] == "ignored" && target["target_name"] == "__call_result"
    }));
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

fn wslpath(path: &Path) -> Option<String> {
    let path_for_wsl = path.to_string_lossy().replace('\\', "/");
    let output = Command::new("wsl")
        .arg("wslpath")
        .arg("-a")
        .arg(path_for_wsl)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::trim)
        .find(|line| line.starts_with('/'))
        .map(str::to_string)
}

fn wsl_true_cfg_tool() -> Option<String> {
    let tool = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("target")
        .join("wsl")
        .join("clang-flow-dump-clang-tooling");
    if tool.is_file() {
        return wslpath(&tool);
    }
    None
}
