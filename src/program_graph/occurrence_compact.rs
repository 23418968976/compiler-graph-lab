use super::facts::SymbolOccurrenceLite;
use super::io::{
    file_sha256, for_each_jsonl_typed, read_json, remove_if_exists, write_json_pretty, JsonlSink,
};
use super::{
    OccurrenceCompactCacheStatus, OccurrenceCompactOutputPaths, ProgramGraphArtifactInfo,
    ProgramGraphDiagnostic, ProgramGraphError, ProgramGraphQuality,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::rc::Rc;

const OCCURRENCE_COMPACT_SCHEMA_VERSION: u32 = 1;
const OCCURRENCE_COMPACT_GENERATOR_VERSION: &str = "program_graph_occurrence_compact_v1";
const OCCURRENCE_KEY_KIND: &str = "sha256_occurrence_id";
const OCCURRENCE_DIGEST_BYTES: usize = 32;
const KEYSET_MAGIC: &[u8; 8] = b"PGOKST1\0";
const ID_TABLE_MAGIC: &[u8; 8] = b"PGOIDT1\0";

#[derive(Debug, Clone)]
pub(super) struct OccurrenceCompactLoad {
    pub(super) keyset: OccurrenceKeyset,
    pub(super) occurrence_count: usize,
    pub(super) cache_status: OccurrenceCompactCacheStatus,
    pub(super) manifest_path: PathBuf,
    pub(super) artifacts: BTreeMap<String, ProgramGraphArtifactInfo>,
}

#[derive(Debug, Clone)]
pub(super) struct OccurrenceKeyset {
    digests: Vec<[u8; OCCURRENCE_DIGEST_BYTES]>,
}

impl OccurrenceKeyset {
    pub(super) fn contains_occurrence_id(&self, occurrence_id: &str) -> bool {
        let digest = occurrence_digest(occurrence_id);
        self.digests.binary_search(&digest).is_ok()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct OccurrenceCompactManifest {
    schema_version: u32,
    generator_version: String,
    key_kind: String,
    digest_bytes: usize,
    occurrence_count: usize,
    source_file_count: usize,
    derived_from: BTreeMap<String, String>,
    artifacts: BTreeMap<String, ProgramGraphArtifactInfo>,
}

#[derive(Debug, Clone)]
struct OccurrenceCompactRecord {
    digest: [u8; OCCURRENCE_DIGEST_BYTES],
    occurrence_id: String,
    tu_id: Option<u64>,
    function_id: Option<String>,
    cfg_block_id: Option<String>,
    cfg_element_id: Option<String>,
    role: Option<String>,
    access_path: Option<String>,
    file_id: Option<String>,
    line: Option<u64>,
    column: Option<u64>,
    confidence: Option<String>,
}

struct SourceFileIndexRow {
    file_id: String,
    path: String,
    relative_path: Option<String>,
}

pub(super) fn load_or_build_occurrence_compact(
    outputs: &OccurrenceCompactOutputPaths,
    symbol_occurrences_path: &Path,
    derived_from: BTreeMap<String, String>,
    tu_ids: &HashSet<u64>,
    function_ids: &HashSet<Rc<str>>,
    block_ids: &HashSet<Rc<str>>,
    element_ids: &HashSet<Rc<str>>,
    quality: &mut ProgramGraphQuality,
    diagnostics: &mut Vec<ProgramGraphDiagnostic>,
) -> Result<OccurrenceCompactLoad, ProgramGraphError> {
    if let Some(load) = try_load_existing_compact(outputs, &derived_from)? {
        return Ok(load);
    }

    build_occurrence_compact(
        outputs,
        symbol_occurrences_path,
        derived_from,
        tu_ids,
        function_ids,
        block_ids,
        element_ids,
        quality,
        diagnostics,
    )
}

fn try_load_existing_compact(
    outputs: &OccurrenceCompactOutputPaths,
    derived_from: &BTreeMap<String, String>,
) -> Result<Option<OccurrenceCompactLoad>, ProgramGraphError> {
    if !outputs.manifest.exists() {
        return Ok(None);
    }
    let Ok(manifest) = read_json::<OccurrenceCompactManifest>(&outputs.manifest) else {
        return Ok(None);
    };
    if manifest.schema_version != OCCURRENCE_COMPACT_SCHEMA_VERSION
        || manifest.generator_version != OCCURRENCE_COMPACT_GENERATOR_VERSION
        || manifest.key_kind != OCCURRENCE_KEY_KIND
        || manifest.digest_bytes != OCCURRENCE_DIGEST_BYTES
        || manifest.derived_from != *derived_from
    {
        return Ok(None);
    }
    for artifact in manifest.artifacts.values() {
        if !artifact.path.exists() {
            return Ok(None);
        }
        if file_sha256(&artifact.path)? != artifact.sha256 {
            return Ok(None);
        }
    }
    let keyset = match read_keyset(&outputs.keyset_sha256) {
        Ok(keyset) => keyset,
        Err(_) => return Ok(None),
    };
    if keyset.digests.len() != manifest.occurrence_count {
        return Ok(None);
    }
    Ok(Some(OccurrenceCompactLoad {
        keyset,
        occurrence_count: manifest.occurrence_count,
        cache_status: OccurrenceCompactCacheStatus::Reused,
        manifest_path: outputs.manifest.clone(),
        artifacts: manifest.artifacts,
    }))
}

fn build_occurrence_compact(
    outputs: &OccurrenceCompactOutputPaths,
    symbol_occurrences_path: &Path,
    derived_from: BTreeMap<String, String>,
    tu_ids: &HashSet<u64>,
    function_ids: &HashSet<Rc<str>>,
    block_ids: &HashSet<Rc<str>>,
    element_ids: &HashSet<Rc<str>>,
    quality: &mut ProgramGraphQuality,
    diagnostics: &mut Vec<ProgramGraphDiagnostic>,
) -> Result<OccurrenceCompactLoad, ProgramGraphError> {
    fs::create_dir_all(outputs.manifest.parent().unwrap_or_else(|| Path::new("."))).map_err(
        |source| ProgramGraphError::Io {
            path: outputs.manifest.clone(),
            source,
        },
    )?;
    remove_compact_outputs(outputs)?;

    let diagnostic_start = diagnostics.len();
    let mut records = Vec::new();
    let mut source_files = BTreeMap::<String, SourceFileIndexRow>::new();
    for_each_jsonl_typed(symbol_occurrences_path, |value: SymbolOccurrenceLite| {
        validate_tu(
            value.tu_id,
            "symbol_occurrences",
            tu_ids,
            quality,
            diagnostics,
        );
        validate_function_ref(
            value.enclosing_function_id.as_deref(),
            "symbol occurrence enclosing_function_id is unknown or missing",
            function_ids,
            quality,
            diagnostics,
        );
        validate_cfg_binding(
            value.cfg_block_id.as_deref(),
            value.cfg_element_id.as_deref(),
            "symbol occurrence",
            block_ids,
            element_ids,
            quality,
            diagnostics,
        );
        if missing_span(&value.path, &value.range) {
            quality.missing_source_span_count += 1;
            diagnostics.push(ProgramGraphDiagnostic::error(
                "missing_source_span",
                "symbol occurrence is missing path or range",
            ));
        }

        let Some(occurrence_id) = value.occurrence_id else {
            diagnostics.push(ProgramGraphDiagnostic::error(
                "missing_occurrence_id",
                "symbol occurrence is missing occurrence_id",
            ));
            return Ok(());
        };

        let file_id = value.path.as_deref().map(file_id_for_path);
        if let (Some(file_id), Some(path)) = (file_id.as_deref(), value.path.as_deref()) {
            source_files
                .entry(file_id.to_string())
                .or_insert_with(|| SourceFileIndexRow {
                    file_id: file_id.to_string(),
                    path: path.to_string(),
                    relative_path: value.relative_path.clone(),
                });
        }
        let (line, column) = range_start_line_column(value.range.as_ref());
        records.push(OccurrenceCompactRecord {
            digest: occurrence_digest(&occurrence_id),
            occurrence_id,
            tu_id: value.tu_id,
            function_id: value.enclosing_function_id,
            cfg_block_id: value.cfg_block_id,
            cfg_element_id: value.cfg_element_id,
            role: value.role,
            access_path: value.access_path.filter(|value| !value.is_empty()),
            file_id,
            line,
            column,
            confidence: value.confidence,
        });
        Ok(())
    })?;

    records.sort_by(|left, right| {
        left.digest
            .cmp(&right.digest)
            .then_with(|| left.occurrence_id.cmp(&right.occurrence_id))
    });
    let keyset = OccurrenceKeyset {
        digests: records.iter().map(|record| record.digest).collect(),
    };

    if diagnostics.len() != diagnostic_start {
        remove_compact_outputs(outputs)?;
        return Ok(OccurrenceCompactLoad {
            occurrence_count: records.len(),
            keyset,
            cache_status: OccurrenceCompactCacheStatus::Generated,
            manifest_path: outputs.manifest.clone(),
            artifacts: BTreeMap::new(),
        });
    }

    write_keyset(&outputs.keyset_sha256, &keyset)?;
    write_id_table(&outputs.id_table, &records)?;
    write_trace_rows(&outputs.trace_rows, &records)?;
    write_source_files(&outputs.source_files, source_files)?;

    let mut artifacts = BTreeMap::new();
    artifacts.insert(
        "occurrence_keyset_sha256".to_string(),
        artifact_info(&outputs.keyset_sha256, Some(records.len()))?,
    );
    artifacts.insert(
        "occurrence_id_table".to_string(),
        artifact_info(&outputs.id_table, Some(records.len()))?,
    );
    artifacts.insert(
        "occurrence_trace_rows".to_string(),
        artifact_info(&outputs.trace_rows, Some(records.len()))?,
    );
    artifacts.insert(
        "source_files".to_string(),
        artifact_info(&outputs.source_files, None)?,
    );

    let source_file_count = artifacts
        .get("source_files")
        .and_then(|artifact| artifact.row_count)
        .unwrap_or(0);
    let manifest = OccurrenceCompactManifest {
        schema_version: OCCURRENCE_COMPACT_SCHEMA_VERSION,
        generator_version: OCCURRENCE_COMPACT_GENERATOR_VERSION.to_string(),
        key_kind: OCCURRENCE_KEY_KIND.to_string(),
        digest_bytes: OCCURRENCE_DIGEST_BYTES,
        occurrence_count: records.len(),
        source_file_count,
        derived_from,
        artifacts: artifacts.clone(),
    };
    write_json_pretty(&outputs.manifest, &manifest)?;
    artifacts.insert(
        "occurrence_compact_manifest".to_string(),
        artifact_info(&outputs.manifest, None)?,
    );

    Ok(OccurrenceCompactLoad {
        keyset,
        occurrence_count: records.len(),
        cache_status: OccurrenceCompactCacheStatus::Generated,
        manifest_path: outputs.manifest.clone(),
        artifacts,
    })
}

fn remove_compact_outputs(outputs: &OccurrenceCompactOutputPaths) -> Result<(), ProgramGraphError> {
    remove_if_exists(&outputs.manifest)?;
    remove_if_exists(&outputs.keyset_sha256)?;
    remove_if_exists(&outputs.id_table)?;
    remove_if_exists(&outputs.trace_rows)?;
    remove_if_exists(&outputs.source_files)
}

fn artifact_info(
    path: &Path,
    row_count: Option<usize>,
) -> Result<ProgramGraphArtifactInfo, ProgramGraphError> {
    let metadata = fs::metadata(path).map_err(|source| ProgramGraphError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(ProgramGraphArtifactInfo {
        path: path.to_path_buf(),
        sha256: file_sha256(path)?,
        bytes: metadata.len(),
        row_count: row_count.or_else(|| jsonl_row_count(path).ok()),
    })
}

fn jsonl_row_count(path: &Path) -> Result<usize, ProgramGraphError> {
    let contents = fs::read_to_string(path).map_err(|source| ProgramGraphError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(contents
        .lines()
        .filter(|line| !line.trim().is_empty())
        .count())
}

fn write_keyset(path: &Path, keyset: &OccurrenceKeyset) -> Result<(), ProgramGraphError> {
    let mut file = fs::File::create(path).map_err(|source| ProgramGraphError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    file.write_all(KEYSET_MAGIC)
        .map_err(|source| ProgramGraphError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    file.write_all(&(keyset.digests.len() as u64).to_le_bytes())
        .map_err(|source| ProgramGraphError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    for digest in &keyset.digests {
        file.write_all(digest)
            .map_err(|source| ProgramGraphError::Io {
                path: path.to_path_buf(),
                source,
            })?;
    }
    Ok(())
}

pub(super) fn read_keyset(path: &Path) -> Result<OccurrenceKeyset, ProgramGraphError> {
    let mut bytes = Vec::new();
    fs::File::open(path)
        .map_err(|source| ProgramGraphError::Io {
            path: path.to_path_buf(),
            source,
        })?
        .read_to_end(&mut bytes)
        .map_err(|source| ProgramGraphError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    let header_len = KEYSET_MAGIC.len() + 8;
    if bytes.len() < header_len || &bytes[..KEYSET_MAGIC.len()] != KEYSET_MAGIC {
        return Err(ProgramGraphError::JsonValue(serde_json::Error::io(
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "bad occurrence keyset magic",
            ),
        )));
    }
    let mut count_bytes = [0_u8; 8];
    count_bytes.copy_from_slice(&bytes[KEYSET_MAGIC.len()..header_len]);
    let count = u64::from_le_bytes(count_bytes) as usize;
    let expected_len = header_len
        .checked_add(count.checked_mul(OCCURRENCE_DIGEST_BYTES).ok_or_else(|| {
            ProgramGraphError::JsonValue(serde_json::Error::io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "occurrence keyset count overflow",
            )))
        })?)
        .ok_or_else(|| {
            ProgramGraphError::JsonValue(serde_json::Error::io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "occurrence keyset length overflow",
            )))
        })?;
    if bytes.len() != expected_len {
        return Err(ProgramGraphError::JsonValue(serde_json::Error::io(
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "bad occurrence keyset count",
            ),
        )));
    }
    let mut digests = Vec::with_capacity(count);
    for chunk in bytes[header_len..].chunks_exact(OCCURRENCE_DIGEST_BYTES) {
        let mut digest = [0_u8; OCCURRENCE_DIGEST_BYTES];
        digest.copy_from_slice(chunk);
        digests.push(digest);
    }
    if !digests.windows(2).all(|window| window[0] <= window[1]) {
        return Err(ProgramGraphError::JsonValue(serde_json::Error::io(
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "unsorted occurrence keyset",
            ),
        )));
    }
    Ok(OccurrenceKeyset { digests })
}

fn write_id_table(
    path: &Path,
    records: &[OccurrenceCompactRecord],
) -> Result<(), ProgramGraphError> {
    let mut file = fs::File::create(path).map_err(|source| ProgramGraphError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    file.write_all(ID_TABLE_MAGIC)
        .map_err(|source| ProgramGraphError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    file.write_all(&(records.len() as u64).to_le_bytes())
        .map_err(|source| ProgramGraphError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    for record in records {
        let bytes = record.occurrence_id.as_bytes();
        file.write_all(&(bytes.len() as u32).to_le_bytes())
            .map_err(|source| ProgramGraphError::Io {
                path: path.to_path_buf(),
                source,
            })?;
        file.write_all(bytes)
            .map_err(|source| ProgramGraphError::Io {
                path: path.to_path_buf(),
                source,
            })?;
    }
    Ok(())
}

fn write_trace_rows(
    path: &Path,
    records: &[OccurrenceCompactRecord],
) -> Result<(), ProgramGraphError> {
    let mut sink = JsonlSink::create(path)?;
    for (ordinal, record) in records.iter().enumerate() {
        let mut trace_row = json!({
            "ordinal": ordinal,
            "tu_id": record.tu_id,
            "function_id": record.function_id,
            "cfg_block_id": record.cfg_block_id,
            "cfg_element_id": record.cfg_element_id,
            "role": record.role,
            "file_id": record.file_id,
            "line": record.line,
            "column": record.column,
            "confidence": record.confidence,
        });
        if let Some(access_path) = &record.access_path {
            trace_row["access_path"] = json!(access_path);
        }
        sink.push(trace_row);
    }
    sink.finish()?;
    Ok(())
}

fn write_source_files(
    path: &Path,
    source_files: BTreeMap<String, SourceFileIndexRow>,
) -> Result<(), ProgramGraphError> {
    let mut sink = JsonlSink::create(path)?;
    for source_file in source_files.into_values() {
        sink.push(json!({
            "file_id": source_file.file_id,
            "path": source_file.path,
            "relative_path": source_file.relative_path,
        }));
    }
    sink.finish()?;
    Ok(())
}

pub(super) fn occurrence_digest(occurrence_id: &str) -> [u8; OCCURRENCE_DIGEST_BYTES] {
    let digest = Sha256::digest(occurrence_id.as_bytes());
    let mut bytes = [0_u8; OCCURRENCE_DIGEST_BYTES];
    bytes.copy_from_slice(&digest);
    bytes
}

fn file_id_for_path(path: &str) -> String {
    let normalized = path.replace('\\', "/").to_lowercase();
    let digest = Sha256::digest(normalized.as_bytes());
    format!("{:x}", digest)[..16].to_string()
}

fn range_start_line_column(range: Option<&Value>) -> (Option<u64>, Option<u64>) {
    let Some(range) = range else {
        return (None, None);
    };
    let Some(start) = range.get("start") else {
        return (None, None);
    };
    (
        start.get("line").and_then(Value::as_u64),
        start.get("column").and_then(Value::as_u64),
    )
}

fn missing_span(path: &Option<String>, range: &Option<Value>) -> bool {
    path.as_deref().is_none_or(str::is_empty) || range.is_none()
}

fn validate_tu(
    tu_id: Option<u64>,
    label: &str,
    tu_ids: &HashSet<u64>,
    quality: &mut ProgramGraphQuality,
    diagnostics: &mut Vec<ProgramGraphDiagnostic>,
) {
    if !tu_id.is_some_and(|tu_id| tu_ids.contains(&tu_id)) {
        quality.orphan_tu_count += 1;
        diagnostics.push(ProgramGraphDiagnostic::error(
            "orphan_tu",
            format!("{label} fact references an unknown or missing tu_id"),
        ));
    }
}

fn validate_function_ref(
    function_id: Option<&str>,
    message: &str,
    function_ids: &HashSet<Rc<str>>,
    quality: &mut ProgramGraphQuality,
    diagnostics: &mut Vec<ProgramGraphDiagnostic>,
) {
    if !function_id.is_some_and(|id| function_ids.contains(id)) {
        quality.unknown_function_ref_count += 1;
        diagnostics.push(ProgramGraphDiagnostic::error(
            "unknown_function_ref",
            message,
        ));
    }
}

fn validate_cfg_binding(
    block_id: Option<&str>,
    element_id: Option<&str>,
    label: &str,
    block_ids: &HashSet<Rc<str>>,
    element_ids: &HashSet<Rc<str>>,
    quality: &mut ProgramGraphQuality,
    diagnostics: &mut Vec<ProgramGraphDiagnostic>,
) {
    match block_id {
        Some(id) if block_ids.contains(id) => {}
        Some(_) => {
            quality.unknown_block_ref_count += 1;
            diagnostics.push(ProgramGraphDiagnostic::error(
                "unknown_block_ref",
                format!("{label} cfg_block_id is not present in cfg_blocks"),
            ));
        }
        None => {
            quality.orphan_cfg_binding_count += 1;
            diagnostics.push(ProgramGraphDiagnostic::error(
                "orphan_cfg_binding",
                format!("{label} is missing cfg_block_id"),
            ));
        }
    }
    match element_id {
        Some(id) if element_ids.contains(id) => {}
        Some(_) => {
            quality.unknown_element_ref_count += 1;
            diagnostics.push(ProgramGraphDiagnostic::error(
                "unknown_element_ref",
                format!("{label} cfg_element_id is not present in cfg_elements"),
            ));
        }
        None => {
            quality.orphan_cfg_binding_count += 1;
            diagnostics.push(ProgramGraphDiagnostic::error(
                "orphan_cfg_binding",
                format!("{label} is missing cfg_element_id"),
            ));
        }
    }
}
