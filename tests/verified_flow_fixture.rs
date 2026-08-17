use compiler_graph_lab::flow_facts::{FlowAnalysisWorld, FlowExecutionOptions};
use compiler_graph_lab::verified_flow::VerifiedPipelineStatus;
use compiler_graph_lab::{run_verified_dump_flow_facts, ReverseCompileRunner, VerifiedFlowRequest};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[test]
fn verified_flow_request_for_wsl_has_public_defaults_and_builders() {
    let request = VerifiedFlowRequest::for_wsl(
        "/project",
        "/project/build/compile_commands.json",
        "/output",
        "/tools/clang-flow-dump-clang-tooling",
    )
    .with_compiler_override("clang++-15")
    .with_flow_execution(FlowExecutionOptions {
        jobs: 4,
        ..FlowExecutionOptions::default()
    });

    assert_eq!(request.project_root, PathBuf::from("/project"));
    assert_eq!(
        request.compile_db_path,
        PathBuf::from("/project/build/compile_commands.json")
    );
    assert_eq!(request.out_dir, PathBuf::from("/output"));
    assert_eq!(request.runner, ReverseCompileRunner::Wsl);
    assert_eq!(request.tool_path, None);
    assert_eq!(
        request.wsl_tool_path.as_deref(),
        Some("/tools/clang-flow-dump-clang-tooling")
    );
    assert_eq!(request.compiler_override.as_deref(), Some("clang++-15"));
    assert_eq!(request.flow_execution.jobs, 4);
    assert_eq!(request.flow_execution.shard_size, None);
    assert!(!request.flow_execution.resume);
    assert_eq!(
        request.flow_execution.analysis_world,
        FlowAnalysisWorld::OpenWorld
    );
}

#[test]
fn verified_flow_fixture_runs_verify_gate_before_flow_dump() {
    let Some(tool_path) = wsl_true_cfg_tool() else {
        return;
    };
    let root = tempfile_dir("compiler-graph-lab-verified-flow");
    let source = root.join("main.cc");
    fs::write(
        &source,
        r#"
int passthrough(int input) { return input; }
int main(int seed) {
    int value = seed;
    int out = passthrough(value);
    return out;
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
            r#"[{{"directory":"{}","file":"{}","arguments":["clang++-15","-std=c++17","-MMD","-MF","main.d","-c","{}","-o","main.o"]}}]"#,
            root_wsl, source_wsl, source_wsl
        ),
    )
    .unwrap();

    let output = run_verified_dump_flow_facts(&VerifiedFlowRequest {
        project_root: root.clone(),
        compile_db_path,
        out_dir: root.join("verified-flow"),
        runner: ReverseCompileRunner::Wsl,
        tool_path: None,
        wsl_tool_path: Some(tool_path),
        compiler_override: None,
        flow_execution: Default::default(),
    })
    .unwrap();

    assert_eq!(output.manifest.status, VerifiedPipelineStatus::Succeeded);
    let verify = output.manifest.verify.as_ref().unwrap();
    assert_eq!(verify.tu_count, 1);
    assert_eq!(verify.failed_count, 0);
    assert_eq!(verify.skipped_count, 0);
    assert_eq!(verify.diagnostics, 0);
    assert!(verify.assurance.l0_compile_db_well_formed);
    assert!(verify.assurance.l1_command_sanitized);
    assert!(verify.assurance.l2_syntax_semantic_valid);

    let flow = output.manifest.flow.as_ref().unwrap();
    assert_eq!(flow.failed_translation_unit_count, 0);
    assert_eq!(flow.diagnostic_count, 0);
    assert_eq!(flow.diagnostics_jsonl_count, 0);
    assert!(flow.function_count > 0);
    assert!(flow.cfg_block_count > 0);
    assert!(flow.cfg_edge_count > 0);
    assert!(flow.cfg_element_count > 0);
    assert!(flow.flow_edge_count > 0);
    assert!(flow.def_use_edge_count > 0);
    assert_eq!(flow.def_use_edge_count, flow.def_use_jsonl_count);
    assert!(flow.abstract_location_count > 0);
    assert_eq!(
        flow.abstract_location_count,
        flow.abstract_location_jsonl_count
    );
    assert_eq!(flow.synthetic_cfg_count, 0);
    assert_eq!(flow.flow_edge_null_cfg_binding_count, 0);
    assert_eq!(flow.flow_edge_missing_tu_id_count, 0);
    assert_eq!(flow.cfg_element_missing_block_count, 0);

    assert!(output.outputs.pipeline_manifest.is_file());
    assert!(output.outputs.verify_report.is_file());
    assert!(output.outputs.verified_tu_plan.is_file());
    assert!(output.outputs.verified_compile_commands.is_file());
    assert!(output.outputs.flow_manifest.is_file());

    let commands: Vec<Value> = serde_json::from_str(
        &fs::read_to_string(&output.outputs.verified_compile_commands).unwrap(),
    )
    .unwrap();
    let args = commands[0]["arguments"].as_array().unwrap();
    assert!(args.iter().any(|arg| arg.as_str() == Some("-std=c++17")));
    assert!(!args.iter().any(|arg| arg.as_str() == Some("-c")));
    assert!(!args.iter().any(|arg| arg.as_str() == Some("-o")));
    assert!(!args.iter().any(|arg| arg.as_str() == Some("-fsyntax-only")));
    assert!(!root.join("main.o").exists());
    assert!(!root.join("main.d").exists());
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
