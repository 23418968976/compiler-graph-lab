use super::{ProgramGraphError, ProgramGraphOutputPaths};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

pub(super) fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T, ProgramGraphError> {
    let contents = fs::read_to_string(path).map_err(|source| ProgramGraphError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    serde_json::from_str(&contents).map_err(|source| ProgramGraphError::Json {
        path: path.to_path_buf(),
        source,
    })
}

pub(super) fn read_jsonl_typed<T: for<'de> Deserialize<'de>>(
    path: &Path,
) -> Result<Vec<T>, ProgramGraphError> {
    let mut values = Vec::new();
    for_each_jsonl_typed(path, |value| {
        values.push(value);
        Ok(())
    })?;
    Ok(values)
}

pub(super) fn for_each_jsonl_typed<T, F>(path: &Path, mut visit: F) -> Result<(), ProgramGraphError>
where
    T: for<'de> Deserialize<'de>,
    F: FnMut(T) -> Result<(), ProgramGraphError>,
{
    let file = fs::File::open(path).map_err(|source| ProgramGraphError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let reader = BufReader::new(file);
    for (index, line) in reader.lines().enumerate() {
        let line = line.map_err(|source| ProgramGraphError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        if line.trim().is_empty() {
            continue;
        }
        let value = serde_json::from_str(&line).map_err(|source| ProgramGraphError::Json {
            path: PathBuf::from(format!("{}:{}", path.display(), index + 1)),
            source,
        })?;
        visit(value)?;
    }
    Ok(())
}

pub(super) fn write_json_pretty<T: Serialize>(
    path: &Path,
    value: &T,
) -> Result<(), ProgramGraphError> {
    let json = serde_json::to_string_pretty(value).map_err(ProgramGraphError::JsonValue)?;
    fs::write(path, json).map_err(|source| ProgramGraphError::Io {
        path: path.to_path_buf(),
        source,
    })
}

pub(super) fn write_jsonl(path: &Path, values: &[Value]) -> Result<(), ProgramGraphError> {
    let file = fs::File::create(path).map_err(|source| ProgramGraphError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut file = BufWriter::new(file);
    for value in values {
        serde_json::to_writer(&mut file, value).map_err(ProgramGraphError::JsonValue)?;
        file.write_all(b"\n")
            .map_err(|source| ProgramGraphError::Io {
                path: path.to_path_buf(),
                source,
            })?;
    }
    file.flush().map_err(|source| ProgramGraphError::Io {
        path: path.to_path_buf(),
        source,
    })
}

pub(super) fn append_file(source: &Path, destination: &Path) -> Result<usize, ProgramGraphError> {
    let source_file = fs::File::open(source).map_err(|source_error| ProgramGraphError::Io {
        path: source.to_path_buf(),
        source: source_error,
    })?;
    let mut reader = BufReader::new(source_file);
    let destination_file = fs::OpenOptions::new()
        .append(true)
        .open(destination)
        .map_err(|source_error| ProgramGraphError::Io {
            path: destination.to_path_buf(),
            source: source_error,
        })?;
    let mut destination_file = BufWriter::new(destination_file);
    let mut count = 0;
    let mut buffer = Vec::new();
    loop {
        buffer.clear();
        let read = reader
            .read_until(b'\n', &mut buffer)
            .map_err(|source_error| ProgramGraphError::Io {
                path: source.to_path_buf(),
                source: source_error,
            })?;
        if read == 0 {
            break;
        }
        if !buffer.iter().all(|byte| byte.is_ascii_whitespace()) {
            count += 1;
        }
        destination_file
            .write_all(&buffer)
            .map_err(|source_error| ProgramGraphError::Io {
                path: destination.to_path_buf(),
                source: source_error,
            })?;
    }
    destination_file
        .flush()
        .map_err(|source_error| ProgramGraphError::Io {
            path: destination.to_path_buf(),
            source: source_error,
        })?;
    Ok(count)
}

pub(super) fn remove_if_exists(path: &Path) -> Result<(), ProgramGraphError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(ProgramGraphError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}

pub(super) struct JsonlSink {
    path: PathBuf,
    file: BufWriter<fs::File>,
    count: usize,
    error: Option<ProgramGraphError>,
}

impl JsonlSink {
    pub(super) fn create(path: &Path) -> Result<Self, ProgramGraphError> {
        let file = fs::File::create(path).map_err(|source| ProgramGraphError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Ok(Self {
            path: path.to_path_buf(),
            file: BufWriter::new(file),
            count: 0,
            error: None,
        })
    }

    pub(super) fn push(&mut self, value: Value) {
        if self.error.is_some() {
            return;
        }
        if let Err(source) = serde_json::to_writer(&mut self.file, &value) {
            self.error = Some(ProgramGraphError::JsonValue(source));
            return;
        }
        if let Err(source) = self.file.write_all(b"\n") {
            self.error = Some(ProgramGraphError::Io {
                path: self.path.clone(),
                source,
            });
            return;
        }
        self.count += 1;
    }

    pub(super) fn finish(mut self) -> Result<usize, ProgramGraphError> {
        if let Some(error) = self.error {
            Err(error)
        } else {
            self.file.flush().map_err(|source| ProgramGraphError::Io {
                path: self.path.clone(),
                source,
            })?;
            Ok(self.count)
        }
    }
}

pub(super) fn file_sha256(path: &Path) -> Result<String, ProgramGraphError> {
    let file = fs::File::open(path).map_err(|source| ProgramGraphError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut reader = BufReader::new(file);
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 1024 * 64];
    loop {
        let read = reader
            .read(&mut buffer)
            .map_err(|source| ProgramGraphError::Io {
                path: path.to_path_buf(),
                source,
            })?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

pub(super) fn output_file_stats(
    outputs: &ProgramGraphOutputPaths,
) -> Result<OutputFileStats, ProgramGraphError> {
    let mut bytes = BTreeMap::new();
    let mut rows = BTreeMap::new();
    let mut sha256 = BTreeMap::new();
    for (key, path) in [
        ("nodes", outputs.nodes.as_path()),
        ("edges", outputs.edges.as_path()),
        ("tu_index", outputs.tu_index.as_path()),
        ("function_index", outputs.function_index.as_path()),
        ("cfg_index", outputs.cfg_index.as_path()),
        ("symbol_index", outputs.symbol_index.as_path()),
        (
            "occurrence_compact_manifest",
            outputs.occurrence_compact.manifest.as_path(),
        ),
        (
            "occurrence_keyset_sha256",
            outputs.occurrence_compact.keyset_sha256.as_path(),
        ),
        (
            "occurrence_id_table",
            outputs.occurrence_compact.id_table.as_path(),
        ),
        (
            "occurrence_trace_rows",
            outputs.occurrence_compact.trace_rows.as_path(),
        ),
        (
            "source_files",
            outputs.occurrence_compact.source_files.as_path(),
        ),
        ("callsite_index", outputs.callsite_index.as_path()),
        ("program_graph_integrity", outputs.integrity.as_path()),
        ("diagnostics", outputs.diagnostics.as_path()),
    ] {
        if path.exists() {
            let stats = jsonl_file_stats(path)?;
            bytes.insert(key.to_string(), stats.bytes);
            if path.extension().and_then(|extension| extension.to_str()) == Some("jsonl") {
                rows.insert(key.to_string(), stats.rows);
            }
            sha256.insert(key.to_string(), stats.sha256);
        }
    }
    Ok(OutputFileStats {
        bytes,
        rows,
        sha256,
    })
}

fn jsonl_file_stats(path: &Path) -> Result<JsonlFileStats, ProgramGraphError> {
    let file = fs::File::open(path).map_err(|source| ProgramGraphError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut reader = BufReader::new(file);
    let mut bytes = 0_u64;
    let mut rows = 0_usize;
    let mut hasher = Sha256::new();
    let mut buffer = Vec::with_capacity(1024 * 64);
    loop {
        buffer.clear();
        let read =
            reader
                .read_until(b'\n', &mut buffer)
                .map_err(|source| ProgramGraphError::Io {
                    path: path.to_path_buf(),
                    source,
                })?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer);
        bytes += read as u64;
        if !buffer.iter().all(|byte| byte.is_ascii_whitespace()) {
            rows += 1;
        }
    }
    Ok(JsonlFileStats {
        bytes,
        rows,
        sha256: format!("{:x}", hasher.finalize()),
    })
}

pub(super) struct OutputFileStats {
    pub(super) bytes: BTreeMap<String, u64>,
    pub(super) rows: BTreeMap<String, usize>,
    pub(super) sha256: BTreeMap<String, String>,
}

struct JsonlFileStats {
    bytes: u64,
    rows: usize,
    sha256: String,
}
