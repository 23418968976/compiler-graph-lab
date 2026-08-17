use crate::compile_db::{parse_command_words, stable_tu_id, stable_tu_key_parts};
use crate::flow_facts::{
    dump_single_flow_facts, load_flow_output, FlowAnalysisWorld, FlowExecutionOptions,
    FlowFactDumpOutput, FlowFactDumpRequest, FlowFactError, FlowManifest, FlowOutputPaths,
    FlowToolRunner,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{mpsc, Arc, Mutex};

const SHARD_STATE_SCHEMA_VERSION: u32 = 1;
const FLOW_FILES: [&str; 13] = [
    "functions.jsonl",
    "cfg_blocks.jsonl",
    "cfg_edges.jsonl",
    "cfg_elements.jsonl",
    "symbol_occurrences.jsonl",
    "var_accesses.jsonl",
    "call_facts.jsonl",
    "flow_edges.jsonl",
    "abstract_locations.jsonl",
    "function_summary_constraints.jsonl",
    "call_resolutions.jsonl",
    "method_hierarchy.jsonl",
    "diagnostics.jsonl",
];

#[derive(Clone)]
struct ShardEntry {
    raw: Value,
    path: String,
    tu_key: String,
    tu_id: u64,
}

#[derive(Clone)]
struct ShardSpec {
    index: usize,
    entries: Vec<ShardEntry>,
    directory: PathBuf,
    compile_db_path: PathBuf,
    identity_map_path: PathBuf,
    state_path: PathBuf,
    checkpoint_key: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct ShardState {
    schema_version: u32,
    shard_index: usize,
    checkpoint_key: String,
    tu_keys: Vec<String>,
    status: String,
}

pub(crate) fn dump_flow_facts_sharded(
    request: &FlowFactDumpRequest,
    options: &FlowExecutionOptions,
    summary_db: Option<&Path>,
    fact_owner_map: Option<&Path>,
    call_resolution_db: Option<&Path>,
) -> Result<FlowFactDumpOutput, FlowFactError> {
    let shard_size = options.shard_size.unwrap();
    let entries = load_shard_entries(&request.compile_db_path)?;
    if entries.is_empty() {
        return Err(FlowFactError::InvalidExecutionOptions(
            "cannot shard an empty compile database".to_string(),
        ));
    }
    let tool_fingerprint = tool_fingerprint(request)?;
    let summary_fingerprint = summary_db.map(hash_file).transpose()?;
    let owner_fingerprint = fact_owner_map.map(hash_file).transpose()?;
    let call_resolution_fingerprint = call_resolution_db.map(hash_file).transpose()?;
    let shard_entries = partition_entries(entries, shard_size);
    let shards_root = request.out_dir.join("shards");
    fs::create_dir_all(&shards_root).map_err(|source| FlowFactError::Io {
        path: shards_root.clone(),
        source,
    })?;

    let mut specs = Vec::with_capacity(shard_entries.len());
    for (index, entries) in shard_entries.into_iter().enumerate() {
        let directory = shards_root.join(format!("shard-{index:05}"));
        fs::create_dir_all(&directory).map_err(|source| FlowFactError::Io {
            path: directory.clone(),
            source,
        })?;
        let compile_db_path = directory.join("compile_commands.json");
        let identity_map_path = directory.join("tu_identity_map.json");
        write_shard_inputs(&compile_db_path, &identity_map_path, &entries)?;
        let checkpoint_key = shard_checkpoint_key(
            &entries,
            &tool_fingerprint,
            summary_fingerprint.as_deref(),
            owner_fingerprint.as_deref(),
            call_resolution_fingerprint.as_deref(),
        );
        specs.push(ShardSpec {
            index,
            entries,
            state_path: directory.join("shard_state.json"),
            directory,
            compile_db_path,
            identity_map_path,
            checkpoint_key,
        });
    }

    let mut completed = Vec::<(usize, FlowFactDumpOutput)>::new();
    let mut pending = VecDeque::new();
    for spec in specs {
        if options.resume && shard_is_reusable(&spec)? {
            completed.push((spec.index, load_flow_output(&spec.directory)?));
        } else {
            pending.push_back(spec);
        }
    }

    if !pending.is_empty() {
        let worker_count = options.jobs.max(1).min(pending.len());
        let queue = Arc::new(Mutex::new(pending));
        let (sender, receiver) = mpsc::channel();
        std::thread::scope(|scope| {
            for _ in 0..worker_count {
                let queue = Arc::clone(&queue);
                let sender = sender.clone();
                scope.spawn(move || loop {
                    let spec = queue.lock().unwrap().pop_front();
                    let Some(spec) = spec else {
                        break;
                    };
                    let result = run_shard(
                        request,
                        &spec,
                        summary_db,
                        fact_owner_map,
                        call_resolution_db,
                        options.analysis_world,
                    )
                    .map(|output| (spec.index, output));
                    if sender.send(result).is_err() {
                        break;
                    }
                });
            }
            drop(sender);
            for result in receiver {
                completed.push(result?);
            }
            Ok::<(), FlowFactError>(())
        })?;
    }

    completed.sort_by_key(|(index, _)| *index);
    merge_shards(request, &completed)
}

fn load_shard_entries(path: &Path) -> Result<Vec<ShardEntry>, FlowFactError> {
    let contents = fs::read_to_string(path).map_err(|source| FlowFactError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let raw_entries: Vec<Value> =
        serde_json::from_str(&contents).map_err(|source| FlowFactError::Json {
            path: path.to_path_buf(),
            source,
        })?;
    let mut entries = Vec::with_capacity(raw_entries.len());
    let mut key_to_entry = HashMap::<String, ShardEntry>::new();
    let mut key_by_id = HashMap::<u64, String>::new();
    for raw in raw_entries {
        let object = raw.as_object().ok_or_else(|| {
            FlowFactError::InvalidExecutionOptions(
                "compile database entries must be JSON objects".to_string(),
            )
        })?;
        let directory = object
            .get("directory")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                FlowFactError::InvalidExecutionOptions(
                    "compile database entry is missing directory".to_string(),
                )
            })?;
        let file = object.get("file").and_then(Value::as_str).ok_or_else(|| {
            FlowFactError::InvalidExecutionOptions(
                "compile database entry is missing file".to_string(),
            )
        })?;
        let arguments = if let Some(arguments) = object.get("arguments").and_then(Value::as_array) {
            arguments
                .iter()
                .map(|value| {
                    value.as_str().map(str::to_string).ok_or_else(|| {
                        FlowFactError::InvalidExecutionOptions(
                            "compile database arguments must be strings".to_string(),
                        )
                    })
                })
                .collect::<Result<Vec<_>, _>>()?
        } else if let Some(command) = object.get("command").and_then(Value::as_str) {
            parse_command_words(command).map_err(|error| {
                FlowFactError::InvalidExecutionOptions(format!(
                    "invalid compile database command: {error}"
                ))
            })?
        } else {
            return Err(FlowFactError::InvalidExecutionOptions(
                "compile database entry has neither arguments nor command".to_string(),
            ));
        };
        let path = lexical_absolute_path(directory, file);
        let tu_key = stable_tu_key_parts(&normalize_slashes(directory), &path, &arguments);
        let tu_id = stable_tu_id(&tu_key);
        if let Some(first_key) = key_by_id.get(&tu_id) {
            if first_key != &tu_key {
                return Err(FlowFactError::InvalidExecutionOptions(format!(
                    "stable TU ID collision for {tu_id}: {first_key} and {tu_key}"
                )));
            }
        } else {
            key_by_id.insert(tu_id, tu_key.clone());
        }
        key_to_entry.entry(tu_key.clone()).or_insert(ShardEntry {
            raw,
            path,
            tu_key,
            tu_id,
        });
    }
    entries.extend(key_to_entry.into_values());
    entries.sort_by(|left, right| left.tu_key.cmp(&right.tu_key));
    Ok(entries)
}

fn partition_entries(entries: Vec<ShardEntry>, shard_size: usize) -> Vec<Vec<ShardEntry>> {
    let mut shards = Vec::<Vec<ShardEntry>>::new();
    let mut paths = Vec::<HashSet<String>>::new();
    for entry in entries {
        let target = shards
            .iter()
            .enumerate()
            .find(|(index, shard)| shard.len() < shard_size && !paths[*index].contains(&entry.path))
            .map(|(index, _)| index)
            .unwrap_or_else(|| {
                shards.push(Vec::new());
                paths.push(HashSet::new());
                shards.len() - 1
            });
        paths[target].insert(entry.path.clone());
        shards[target].push(entry);
    }
    shards
}

fn write_shard_inputs(
    compile_db_path: &Path,
    identity_map_path: &Path,
    entries: &[ShardEntry],
) -> Result<(), FlowFactError> {
    let compile_db = entries
        .iter()
        .map(|entry| entry.raw.clone())
        .collect::<Vec<_>>();
    let identities = entries
        .iter()
        .map(|entry| json!({"path": entry.path, "tu_id": entry.tu_id, "tu_key": entry.tu_key}))
        .collect::<Vec<_>>();
    write_json_atomic(compile_db_path, &compile_db)?;
    write_json_atomic(identity_map_path, &identities)
}

fn run_shard(
    request: &FlowFactDumpRequest,
    spec: &ShardSpec,
    summary_db: Option<&Path>,
    fact_owner_map: Option<&Path>,
    call_resolution_db: Option<&Path>,
    analysis_world: FlowAnalysisWorld,
) -> Result<FlowFactDumpOutput, FlowFactError> {
    let shard_request = FlowFactDumpRequest {
        project_root: request.project_root.clone(),
        compile_db_path: spec.compile_db_path.clone(),
        out_dir: spec.directory.clone(),
        tool_runner: request.tool_runner,
        tool_path: request.tool_path.clone(),
        wsl_tool_path: request.wsl_tool_path.clone(),
    };
    let output = dump_single_flow_facts(
        &shard_request,
        Some(&spec.identity_map_path),
        summary_db,
        fact_owner_map,
        call_resolution_db,
        analysis_world,
    )?;
    let state = ShardState {
        schema_version: SHARD_STATE_SCHEMA_VERSION,
        shard_index: spec.index,
        checkpoint_key: spec.checkpoint_key.clone(),
        tu_keys: spec
            .entries
            .iter()
            .map(|entry| entry.tu_key.clone())
            .collect(),
        status: if output.manifest.failed_translation_unit_count == 0 {
            "succeeded".to_string()
        } else {
            "partial".to_string()
        },
    };
    write_json_atomic(&spec.state_path, &state)?;
    Ok(output)
}

fn shard_is_reusable(spec: &ShardSpec) -> Result<bool, FlowFactError> {
    if !spec.state_path.is_file() || !spec.directory.join("flow_manifest.json").is_file() {
        return Ok(false);
    }
    if FLOW_FILES
        .iter()
        .any(|name| !spec.directory.join(name).is_file())
    {
        return Ok(false);
    }
    let contents = fs::read_to_string(&spec.state_path).map_err(|source| FlowFactError::Io {
        path: spec.state_path.clone(),
        source,
    })?;
    let state: ShardState =
        serde_json::from_str(&contents).map_err(|source| FlowFactError::Json {
            path: spec.state_path.clone(),
            source,
        })?;
    Ok(state.schema_version == SHARD_STATE_SCHEMA_VERSION
        && state.status == "succeeded"
        && state.checkpoint_key == spec.checkpoint_key)
}

fn merge_shards(
    request: &FlowFactDumpRequest,
    completed: &[(usize, FlowFactDumpOutput)],
) -> Result<FlowFactDumpOutput, FlowFactError> {
    let Some((_, first)) = completed.first() else {
        return Err(FlowFactError::InvalidExecutionOptions(
            "no completed flow shards to merge".to_string(),
        ));
    };
    fs::create_dir_all(&request.out_dir).map_err(|source| FlowFactError::Io {
        path: request.out_dir.clone(),
        source,
    })?;
    for name in FLOW_FILES {
        merge_file(
            &request.out_dir.join(name),
            completed
                .iter()
                .map(|(_, output)| output.outputs_path(name)),
        )?;
    }

    let mut manifest = first.manifest.clone();
    manifest.project_root = request.project_root.clone();
    manifest.compile_db_path = request.compile_db_path.clone();
    manifest.out_dir = request.out_dir.clone();
    manifest.translation_unit_count = 0;
    manifest.parsed_translation_unit_count = 0;
    manifest.failed_translation_unit_count = 0;
    manifest.function_count = 0;
    manifest.cfg_block_count = 0;
    manifest.cfg_edge_count = 0;
    manifest.cfg_element_count = 0;
    manifest.symbol_occurrence_count = 0;
    manifest.var_access_count = 0;
    manifest.call_fact_count = 0;
    manifest.flow_edge_count = 0;
    manifest.def_use_edge_count = 0;
    manifest.abstract_location_count = 0;
    manifest.function_summary_constraint_count = 0;
    manifest.function_summary_count = 0;
    manifest.call_binding_count = 0;
    manifest.call_resolution_count = 0;
    manifest.method_hierarchy_count = 0;
    manifest.diagnostic_count = 0;
    let mut limitations = BTreeSet::new();
    for (_, output) in completed {
        ensure_compatible_manifest(&manifest, &output.manifest)?;
        add_counts(&mut manifest, &output.manifest);
        limitations.extend(output.manifest.limitations.iter().cloned());
    }
    limitations.insert(format!(
        "flow collection was merged deterministically from {} resumable shards",
        completed.len()
    ));
    manifest.limitations = limitations.into_iter().collect();
    manifest.outputs = FlowOutputPaths::under(&request.out_dir);
    write_json_atomic(&manifest.outputs.manifest, &manifest)?;
    load_flow_output(&request.out_dir)
}

trait OutputPathByName {
    fn outputs_path(&self, name: &str) -> PathBuf;
}

impl OutputPathByName for FlowFactDumpOutput {
    fn outputs_path(&self, name: &str) -> PathBuf {
        match name {
            "functions.jsonl" => self.outputs.functions.clone(),
            "cfg_blocks.jsonl" => self.outputs.cfg_blocks.clone(),
            "cfg_edges.jsonl" => self.outputs.cfg_edges.clone(),
            "cfg_elements.jsonl" => self.outputs.cfg_elements.clone(),
            "symbol_occurrences.jsonl" => self.outputs.symbol_occurrences.clone(),
            "var_accesses.jsonl" => self.outputs.var_accesses.clone(),
            "call_facts.jsonl" => self.outputs.call_facts.clone(),
            "flow_edges.jsonl" => self.outputs.flow_edges.clone(),
            "abstract_locations.jsonl" => self.outputs.abstract_locations.clone(),
            "function_summary_constraints.jsonl" => {
                self.outputs.function_summary_constraints.clone()
            }
            "call_resolutions.jsonl" => self.outputs.call_resolutions.clone(),
            "method_hierarchy.jsonl" => self.outputs.method_hierarchy.clone(),
            "diagnostics.jsonl" => self.outputs.diagnostics.clone(),
            _ => unreachable!(),
        }
    }
}

fn ensure_compatible_manifest(
    expected: &FlowManifest,
    actual: &FlowManifest,
) -> Result<(), FlowFactError> {
    if expected.schema_version != actual.schema_version
        || expected.collector != actual.collector
        || expected.collector_version != actual.collector_version
    {
        return Err(FlowFactError::InvalidExecutionOptions(format!(
            "incompatible flow shard manifest: expected schema {} collector {} {:?}, got schema {} collector {} {:?}",
            expected.schema_version,
            expected.collector,
            expected.collector_version,
            actual.schema_version,
            actual.collector,
            actual.collector_version
        )));
    }
    Ok(())
}

fn add_counts(target: &mut FlowManifest, source: &FlowManifest) {
    target.translation_unit_count += source.translation_unit_count;
    target.parsed_translation_unit_count += source.parsed_translation_unit_count;
    target.failed_translation_unit_count += source.failed_translation_unit_count;
    target.function_count += source.function_count;
    target.cfg_block_count += source.cfg_block_count;
    target.cfg_edge_count += source.cfg_edge_count;
    target.cfg_element_count += source.cfg_element_count;
    target.symbol_occurrence_count += source.symbol_occurrence_count;
    target.var_access_count += source.var_access_count;
    target.call_fact_count += source.call_fact_count;
    target.flow_edge_count += source.flow_edge_count;
    target.def_use_edge_count += source.def_use_edge_count;
    target.abstract_location_count += source.abstract_location_count;
    target.function_summary_constraint_count += source.function_summary_constraint_count;
    target.function_summary_count += source.function_summary_count;
    target.call_binding_count += source.call_binding_count;
    target.call_resolution_count += source.call_resolution_count;
    target.method_hierarchy_count += source.method_hierarchy_count;
    target.diagnostic_count += source.diagnostic_count;
}

fn merge_file(
    destination: &Path,
    sources: impl Iterator<Item = PathBuf>,
) -> Result<(), FlowFactError> {
    let temporary = destination.with_extension("jsonl.merge.tmp");
    let mut writer =
        BufWriter::new(
            File::create(&temporary).map_err(|source| FlowFactError::Io {
                path: temporary.clone(),
                source,
            })?,
        );
    for source_path in sources {
        let mut reader =
            BufReader::new(
                File::open(&source_path).map_err(|source| FlowFactError::Io {
                    path: source_path.clone(),
                    source,
                })?,
            );
        io::copy(&mut reader, &mut writer).map_err(|source| FlowFactError::Io {
            path: temporary.clone(),
            source,
        })?;
    }
    writer.flush().map_err(|source| FlowFactError::Io {
        path: temporary.clone(),
        source,
    })?;
    replace_file(&temporary, destination)
}

fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> Result<(), FlowFactError> {
    let temporary = path.with_extension("json.tmp");
    let bytes = serde_json::to_vec_pretty(value).map_err(|source| FlowFactError::Json {
        path: path.to_path_buf(),
        source,
    })?;
    fs::write(&temporary, bytes).map_err(|source| FlowFactError::Io {
        path: temporary.clone(),
        source,
    })?;
    replace_file(&temporary, path)
}

fn replace_file(source: &Path, destination: &Path) -> Result<(), FlowFactError> {
    if destination.is_file() {
        fs::remove_file(destination).map_err(|source| FlowFactError::Io {
            path: destination.to_path_buf(),
            source,
        })?;
    }
    fs::rename(source, destination).map_err(|source| FlowFactError::Io {
        path: destination.to_path_buf(),
        source,
    })
}

fn shard_checkpoint_key(
    entries: &[ShardEntry],
    tool_fingerprint: &str,
    summary_fingerprint: Option<&str>,
    owner_fingerprint: Option<&str>,
    call_resolution_fingerprint: Option<&str>,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(SHARD_STATE_SCHEMA_VERSION.to_be_bytes());
    hasher.update(tool_fingerprint.as_bytes());
    hasher.update(summary_fingerprint.unwrap_or("no-summary-db").as_bytes());
    hasher.update(owner_fingerprint.unwrap_or("no-fact-owner-map").as_bytes());
    hasher.update(
        call_resolution_fingerprint
            .unwrap_or("no-call-resolution-db")
            .as_bytes(),
    );
    for entry in entries {
        hasher.update(entry.tu_key.as_bytes());
    }
    format!("{:x}", hasher.finalize())
}

fn tool_fingerprint(request: &FlowFactDumpRequest) -> Result<String, FlowFactError> {
    match request.tool_runner {
        FlowToolRunner::Native => {
            let path = request.tool_path.as_ref().ok_or_else(|| {
                FlowFactError::ToolUnavailable("missing native tool path".to_string())
            })?;
            hash_file(path)
        }
        FlowToolRunner::Wsl => {
            let path = request.wsl_tool_path.as_deref().ok_or_else(|| {
                FlowFactError::ToolUnavailable("missing WSL tool path".to_string())
            })?;
            let output = Command::new("wsl")
                .arg("--exec")
                .arg("sha256sum")
                .arg(path)
                .output()
                .map_err(|source| FlowFactError::Io {
                    path: PathBuf::from("wsl"),
                    source,
                })?;
            if !output.status.success() {
                return Err(FlowFactError::ToolFailed {
                    status: output.status.code(),
                    stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
                    stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
                });
            }
            String::from_utf8_lossy(&output.stdout)
                .split_whitespace()
                .next()
                .map(str::to_string)
                .ok_or_else(|| {
                    FlowFactError::ToolUnavailable(
                        "sha256sum returned no WSL tool fingerprint".to_string(),
                    )
                })
        }
    }
}

fn hash_file(path: &Path) -> Result<String, FlowFactError> {
    let bytes = fs::read(path).map_err(|source| FlowFactError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(format!("{:x}", Sha256::digest(bytes)))
}

fn lexical_absolute_path(directory: &str, file: &str) -> String {
    let directory = normalize_slashes(directory);
    let file = normalize_slashes(file);
    let combined = if is_absolute_path(&file) {
        file
    } else {
        format!("{}/{}", directory.trim_end_matches('/'), file)
    };
    normalize_components(&combined)
}

fn normalize_slashes(value: &str) -> String {
    value.replace('\\', "/")
}

fn is_absolute_path(path: &str) -> bool {
    path.starts_with('/')
        || path
            .as_bytes()
            .get(1)
            .map(|value| *value == b':')
            .unwrap_or(false)
}

fn normalize_components(path: &str) -> String {
    let path = normalize_slashes(path);
    let (prefix, remainder) = if let Some(remainder) = path.strip_prefix('/') {
        ("/".to_string(), remainder)
    } else if path.as_bytes().get(1) == Some(&b':') {
        (path[..2].to_string(), path[2..].trim_start_matches('/'))
    } else {
        (String::new(), path.as_str())
    };
    let mut components = Vec::new();
    for component in remainder.split('/') {
        match component {
            "" | "." => {}
            ".." => {
                components.pop();
            }
            _ => components.push(component),
        }
    }
    if prefix == "/" {
        format!("/{}", components.join("/"))
    } else if prefix.is_empty() {
        components.join("/")
    } else {
        format!("{prefix}/{}", components.join("/"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partitions_same_path_variants_into_different_shards() {
        let entries = vec![
            ShardEntry {
                raw: json!({}),
                path: "/repo/a.cc".to_string(),
                tu_key: "a".to_string(),
                tu_id: 1,
            },
            ShardEntry {
                raw: json!({}),
                path: "/repo/a.cc".to_string(),
                tu_key: "b".to_string(),
                tu_id: 2,
            },
            ShardEntry {
                raw: json!({}),
                path: "/repo/b.cc".to_string(),
                tu_key: "c".to_string(),
                tu_id: 3,
            },
        ];

        let shards = partition_entries(entries, 2);

        assert_eq!(shards.len(), 2);
        assert!(shards.iter().all(|shard| shard
            .iter()
            .map(|entry| &entry.path)
            .collect::<HashSet<_>>()
            .len()
            == shard.len()));
    }

    #[test]
    fn lexical_paths_preserve_wsl_roots() {
        assert_eq!(
            lexical_absolute_path("/home/user/chromium/src/out", "../../base/a.cc"),
            "/home/user/chromium/base/a.cc"
        );
        assert_eq!(
            lexical_absolute_path("C:\\repo\\out", "..\\src\\a.cc"),
            "C:/repo/src/a.cc"
        );
    }
}
