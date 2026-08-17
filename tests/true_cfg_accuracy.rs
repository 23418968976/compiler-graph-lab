use compiler_graph_lab::flow_benchmark::{
    run_flow_benchmark, validate_flow_benchmark_suite, BenchmarkTier, FlowBenchmarkRequest,
};
use compiler_graph_lab::flow_facts::{FlowExecutionOptions, FlowToolRunner};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, MutexGuard};

static WSL_TRUE_CFG_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn flow_correctness_suite_is_structurally_valid() {
    let validation = validate_flow_benchmark_suite(&suite_path()).unwrap();
    assert_eq!(validation.case_count, 26);
    assert_eq!(validation.tier_counts["core"], 26);
    assert!(!validation.tier_counts.contains_key("challenge"));
}

#[test]
#[ignore = "requires the WSL Clang 15 true-CFG collector and runs the complete benchmark"]
fn flow_correctness_suite_runs_with_true_cfg() {
    let _guard = wsl_true_cfg_guard();
    let out_dir = temporary_dir("compiler-graph-lab-flow-correctness");
    let output = run_flow_benchmark(&FlowBenchmarkRequest {
        suite_path: suite_path(),
        out_dir: out_dir.clone(),
        tool_runner: FlowToolRunner::Wsl,
        tool_path: None,
        wsl_tool_path: Some(wsl_true_cfg_tool()),
        c_compiler: Some("clang-15".to_string()),
        cxx_compiler: Some("clang++-15".to_string()),
        case_ids: Vec::new(),
        execution: FlowExecutionOptions::default(),
    })
    .unwrap();

    assert!(output.report.metrics_complete);
    assert_eq!(output.report.case_count, 26);
    let failed_core = output
        .report
        .case_results
        .iter()
        .filter(|case| case.tier == BenchmarkTier::Core && !case.adjusted_pass)
        .map(|case| case.case_id.as_str())
        .collect::<Vec<_>>();
    assert!(
        failed_core.is_empty(),
        "core benchmark failures: {failed_core:?}"
    );
    assert!(output.report.case_results.iter().all(|case| case.scorable));

    fs::remove_dir_all(out_dir).unwrap();
}

fn suite_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("benchmarks")
        .join("flow-correctness")
        .join("suite.json")
}

fn temporary_dir(name: &str) -> PathBuf {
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

fn wsl_true_cfg_guard() -> MutexGuard<'static, ()> {
    WSL_TRUE_CFG_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn wsl_true_cfg_tool() -> String {
    let tool = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("target")
        .join("wsl")
        .join("clang-flow-dump-clang-tooling");
    assert!(
        tool.is_file(),
        "missing true-CFG collector at {}; build it before running this ignored test",
        tool.display()
    );
    wslpath(&tool).unwrap_or_else(|| panic!("could not convert {} to a WSL path", tool.display()))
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
