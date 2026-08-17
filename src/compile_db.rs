use crate::model::{
    CompileCommandEntry, CompileDbDiscovery, CompilerInvocation, LabDiagnostic, TranslationUnit,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::error::Error;
use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::path::{Component, Path, PathBuf};

#[derive(Debug)]
pub enum CompileDbError {
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    Json {
        path: PathBuf,
        source: serde_json::Error,
    },
    MissingCommand {
        index: usize,
    },
    InvalidCommand {
        index: usize,
        source: CommandParseError,
    },
    StableIdentityCollision {
        tu_id: u64,
        first_key: String,
        second_key: String,
    },
}

impl fmt::Display for CompileDbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CompileDbError::Io { path, source } => {
                write!(
                    f,
                    "failed to read compile DB {}: {}",
                    path.display(),
                    source
                )
            }
            CompileDbError::Json { path, source } => {
                write!(
                    f,
                    "failed to parse compile DB {}: {}",
                    path.display(),
                    source
                )
            }
            CompileDbError::MissingCommand { index } => {
                write!(
                    f,
                    "compile DB entry {index} has neither arguments nor command"
                )
            }
            CompileDbError::InvalidCommand { index, source } => {
                write!(
                    f,
                    "compile DB entry {index} has an invalid command: {source}"
                )
            }
            CompileDbError::StableIdentityCollision {
                tu_id,
                first_key,
                second_key,
            } => write!(
                f,
                "stable TU identity collision for {tu_id}: {first_key} and {second_key}"
            ),
        }
    }
}

impl Error for CompileDbError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            CompileDbError::Io { source, .. } => Some(source),
            CompileDbError::Json { source, .. } => Some(source),
            CompileDbError::InvalidCommand { source, .. } => Some(source),
            CompileDbError::MissingCommand { .. }
            | CompileDbError::StableIdentityCollision { .. } => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandParseError {
    message: String,
}

impl CommandParseError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for CommandParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl Error for CommandParseError {}

#[derive(Debug, Deserialize)]
struct RawCompileCommand {
    directory: String,
    file: String,
    arguments: Option<Vec<String>>,
    command: Option<String>,
    output: Option<String>,
}

pub fn discover_compile_database(
    project_root: impl AsRef<Path>,
    explicit_path: Option<&Path>,
) -> CompileDbDiscovery {
    let project_root = normalize_path(project_root.as_ref());
    let mut searched = Vec::new();

    if let Some(explicit_path) = explicit_path {
        let path = normalize_path(resolve_path(&project_root, explicit_path));
        searched.push(path.clone());
        let found = path.is_file();
        let diagnostics = if found {
            Vec::new()
        } else {
            vec![LabDiagnostic::warning(
                "compile_db_missing",
                format!("compile database not found at {}", path.display()),
            )
            .with_path(path.clone())]
        };
        return CompileDbDiscovery {
            project_root,
            compile_db_path: found.then_some(path),
            searched,
            found,
            diagnostics,
        };
    }

    let mut candidates = vec![
        project_root.join("compile_commands.json"),
        project_root.join("build").join("compile_commands.json"),
        project_root.join("out").join("compile_commands.json"),
        project_root.join("_build").join("compile_commands.json"),
        project_root
            .join("cmake-build-debug")
            .join("compile_commands.json"),
        project_root
            .join("cmake-build-release")
            .join("compile_commands.json"),
    ];
    if let Ok(entries) = fs::read_dir(&project_root) {
        let mut cmake_build_candidates = entries
            .flatten()
            .filter_map(|entry| {
                let name = entry.file_name();
                let name = name.to_string_lossy();
                if name.starts_with("cmake-build-") {
                    Some(entry.path().join("compile_commands.json"))
                } else {
                    None
                }
            })
            .collect::<Vec<_>>();
        cmake_build_candidates.sort();
        candidates.extend(cmake_build_candidates);
    }

    candidates.dedup();
    searched.extend(candidates.iter().map(normalize_path));
    let compile_db_path = searched
        .iter()
        .find(|candidate| candidate.is_file())
        .cloned();
    let found = compile_db_path.is_some();
    let diagnostics = if found {
        Vec::new()
    } else {
        vec![LabDiagnostic::warning(
            "compile_db_missing",
            "no compile_commands.json found under project root",
        )]
    };

    CompileDbDiscovery {
        project_root,
        compile_db_path,
        searched,
        found,
        diagnostics,
    }
}

pub fn load_compile_database(
    path: impl AsRef<Path>,
) -> Result<Vec<CompileCommandEntry>, CompileDbError> {
    let path = path.as_ref();
    let contents = fs::read_to_string(path).map_err(|source| CompileDbError::Io {
        path: path.to_path_buf(),
        source,
    })?;

    parse_compile_database(&contents, path)
}

pub fn parse_compile_database(
    contents: &str,
    compile_db_path: impl AsRef<Path>,
) -> Result<Vec<CompileCommandEntry>, CompileDbError> {
    let compile_db_path = compile_db_path.as_ref();
    let contents = contents.strip_prefix('\u{feff}').unwrap_or(contents);
    let raw_entries: Vec<RawCompileCommand> =
        serde_json::from_str(contents).map_err(|source| CompileDbError::Json {
            path: compile_db_path.to_path_buf(),
            source,
        })?;

    let base_dir = compile_db_path.parent().unwrap_or_else(|| Path::new("."));
    raw_entries
        .into_iter()
        .enumerate()
        .map(|(index, raw)| normalize_entry(index, raw, base_dir))
        .collect()
}

pub fn translation_units(entries: &[CompileCommandEntry]) -> Vec<TranslationUnit> {
    entries
        .iter()
        .map(|entry| TranslationUnit {
            index: entry.index,
            source_path: entry.file.clone(),
            working_dir: entry.directory.clone(),
            compiler: CompilerInvocation::from_arguments(&entry.arguments),
            arguments: entry.arguments.clone(),
            output: entry.output.clone(),
        })
        .collect()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StableTuIdentity {
    pub original_index: usize,
    pub tu_key: String,
    pub tu_id: u64,
    pub path: PathBuf,
}

pub fn stable_tu_identities(
    entries: &[CompileCommandEntry],
) -> Result<Vec<StableTuIdentity>, CompileDbError> {
    let mut keys_by_id = HashMap::<u64, String>::new();
    let mut identities = Vec::with_capacity(entries.len());
    for entry in entries {
        let tu_key = stable_tu_key(entry);
        let tu_id = stable_tu_id(&tu_key);
        if let Some(first_key) = keys_by_id.get(&tu_id) {
            if first_key != &tu_key {
                return Err(CompileDbError::StableIdentityCollision {
                    tu_id,
                    first_key: first_key.clone(),
                    second_key: tu_key,
                });
            }
        } else {
            keys_by_id.insert(tu_id, tu_key.clone());
        }
        identities.push(StableTuIdentity {
            original_index: entry.index,
            tu_key,
            tu_id,
            path: entry.file.clone(),
        });
    }
    Ok(identities)
}

fn stable_tu_key(entry: &CompileCommandEntry) -> String {
    stable_tu_key_parts(
        &entry.directory.to_string_lossy(),
        &entry.file.to_string_lossy(),
        &entry.arguments,
    )
}

pub fn stable_tu_key_parts(directory: &str, file: &str, arguments: &[String]) -> String {
    let mut hasher = Sha256::new();
    hash_identity_field(&mut hasher, directory.as_bytes());
    hash_identity_field(&mut hasher, file.as_bytes());
    for argument in arguments {
        hash_identity_field(&mut hasher, argument.as_bytes());
    }
    let digest = hasher.finalize();
    let mut key = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write;
        write!(key, "{byte:02x}").unwrap();
    }
    key
}

pub fn stable_tu_id(tu_key: &str) -> u64 {
    u64::from_str_radix(&tu_key[..16], 16).unwrap() & i64::MAX as u64
}

fn hash_identity_field(hasher: &mut Sha256, value: &[u8]) {
    hasher.update((value.len() as u64).to_be_bytes());
    hasher.update(value);
}

pub fn normalize_path(path: impl AsRef<Path>) -> PathBuf {
    let path = path.as_ref();
    let mut prefix: Option<OsString> = None;
    let mut has_root = false;
    let mut parts: Vec<OsString> = Vec::new();

    for component in path.components() {
        match component {
            Component::Prefix(value) => {
                prefix = Some(value.as_os_str().to_os_string());
            }
            Component::RootDir => {
                has_root = true;
                parts.clear();
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if parts.last().map(|part| part != "..").unwrap_or(false) {
                    parts.pop();
                } else if !has_root {
                    parts.push(OsString::from(".."));
                }
            }
            Component::Normal(value) => {
                parts.push(value.to_os_string());
            }
        }
    }

    let mut normalized = PathBuf::new();
    if let Some(prefix) = prefix {
        normalized.push(prefix);
    }
    if has_root {
        normalized.push(std::path::MAIN_SEPARATOR.to_string());
    }
    for part in parts {
        normalized.push(part);
    }

    if normalized.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        normalized
    }
}

fn normalize_entry(
    index: usize,
    raw: RawCompileCommand,
    base_dir: &Path,
) -> Result<CompileCommandEntry, CompileDbError> {
    let directory = normalize_path(resolve_path(base_dir, &raw.directory));
    let file = normalize_path(resolve_path(&directory, &raw.file));
    let output = raw
        .output
        .map(|output| normalize_path(resolve_path(&directory, output)));
    let command = raw.command;
    let arguments = match raw.arguments {
        Some(arguments) => arguments,
        None => {
            let command = command
                .as_deref()
                .ok_or(CompileDbError::MissingCommand { index })?;
            parse_command_words(command)
                .map_err(|source| CompileDbError::InvalidCommand { index, source })?
        }
    };

    Ok(CompileCommandEntry {
        index,
        directory,
        file,
        arguments,
        command,
        output,
    })
}

pub fn resolve_path(base: &Path, value: impl AsRef<Path>) -> PathBuf {
    let value = value.as_ref();
    if value.is_absolute() {
        value.to_path_buf()
    } else {
        base.join(value)
    }
}

pub fn parse_command_words(command: &str) -> Result<Vec<String>, CommandParseError> {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Mode {
        Normal,
        SingleQuoted,
        DoubleQuoted,
    }

    let mut words = Vec::new();
    let mut current = String::new();
    let mut in_word = false;
    let mut mode = Mode::Normal;
    let mut chars = command.chars().peekable();
    let windows_style =
        command.contains(":\\") || command.contains(".exe") || command.contains(" /");

    while let Some(ch) = chars.next() {
        match mode {
            Mode::Normal => match ch {
                ch if ch.is_whitespace() => {
                    if in_word {
                        words.push(std::mem::take(&mut current));
                        in_word = false;
                    }
                }
                '\'' => {
                    mode = Mode::SingleQuoted;
                    in_word = true;
                }
                '"' => {
                    mode = Mode::DoubleQuoted;
                    in_word = true;
                }
                '\\' => {
                    if let Some(next) = chars.peek().copied() {
                        if (!windows_style && next.is_whitespace())
                            || matches!(next, '\'' | '"' | '\\')
                        {
                            current.push(chars.next().expect("peeked character exists"));
                        } else {
                            current.push(ch);
                        }
                    } else {
                        current.push(ch);
                    }
                    in_word = true;
                }
                _ => {
                    current.push(ch);
                    in_word = true;
                }
            },
            Mode::SingleQuoted => {
                if ch == '\'' {
                    mode = Mode::Normal;
                } else {
                    current.push(ch);
                }
            }
            Mode::DoubleQuoted => match ch {
                '"' => {
                    mode = Mode::Normal;
                }
                '\\' => {
                    if let Some(next) = chars.peek().copied() {
                        if matches!(next, '"' | '\\' | '$' | '`') || next == '\n' {
                            current.push(chars.next().expect("peeked character exists"));
                        } else {
                            current.push(ch);
                        }
                    } else {
                        current.push(ch);
                    }
                }
                _ => current.push(ch),
            },
        }
    }

    if mode != Mode::Normal {
        return Err(CommandParseError::new("unclosed quote"));
    }

    if in_word {
        words.push(current);
    }

    Ok(words)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_arguments_entry_and_normalizes_paths() {
        let json = r#"[
          {
            "directory": "build",
            "file": "../src/main.cc",
            "arguments": ["clang++", "-c", "../src/main.cc"],
            "command": "wrong --should-not-be-used",
            "output": "main.o"
          }
        ]"#;

        let commands = parse_compile_database(json, r"C:\repo\compile_commands.json").unwrap();

        assert_eq!(commands[0].arguments, ["clang++", "-c", "../src/main.cc"]);
        assert_eq!(commands[0].directory, PathBuf::from(r"C:\repo\build"));
        assert_eq!(commands[0].file, PathBuf::from(r"C:\repo\src\main.cc"));
        assert_eq!(
            commands[0].output,
            Some(PathBuf::from(r"C:\repo\build\main.o"))
        );
    }

    #[test]
    fn parses_quoted_windows_command_without_shell_execution() {
        let json = r#"[
          {
            "directory": "C:/work/build",
            "file": "../src/file with spaces.cc",
            "command": "clang++ -DNAME=\"hello world\" -c \"../src/file with spaces.cc\""
          }
        ]"#;

        let commands = parse_compile_database(json, "C:/work/build/compile_commands.json").unwrap();

        assert_eq!(
            commands[0].arguments,
            [
                "clang++",
                "-DNAME=hello world",
                "-c",
                "../src/file with spaces.cc"
            ]
        );
        assert!(commands[0].file.ends_with("src/file with spaces.cc"));
    }

    #[test]
    fn keeps_windows_backslashes_when_parsing_command() {
        let words =
            parse_command_words(r#"cl.exe /c C:\repo\src\main.cc /FoC:\repo\build\main.obj"#)
                .unwrap();

        assert_eq!(
            words,
            [
                "cl.exe",
                "/c",
                r"C:\repo\src\main.cc",
                r"/FoC:\repo\build\main.obj"
            ]
        );
    }

    #[test]
    fn rejects_unclosed_quotes() {
        let error = parse_command_words(r#"clang++ "unterminated"#).unwrap_err();

        assert_eq!(error.to_string(), "unclosed quote");
    }

    #[test]
    fn accepts_utf8_bom() {
        let json = "\u{feff}[]";

        let commands = parse_compile_database(json, r"C:\repo\compile_commands.json").unwrap();

        assert!(commands.is_empty());
    }

    #[test]
    fn stable_tu_identity_survives_compile_db_reordering() {
        let json = r#"[
          {"directory":"C:/repo/out","file":"C:/repo/a.cc","arguments":["clang++","-c","a.cc"]},
          {"directory":"C:/repo/out","file":"C:/repo/b.cc","arguments":["clang++","-DVALUE=1","-c","b.cc"]}
        ]"#;
        let entries = parse_compile_database(json, "C:/repo/out/compile_commands.json").unwrap();
        let mut reversed = entries.clone();
        reversed.reverse();

        let first = stable_tu_identities(&entries).unwrap();
        let second = stable_tu_identities(&reversed).unwrap();

        for identity in first {
            let matching = second
                .iter()
                .find(|candidate| candidate.path == identity.path)
                .unwrap();
            assert_eq!(matching.tu_key, identity.tu_key);
            assert_eq!(matching.tu_id, identity.tu_id);
        }
    }

    #[test]
    fn stable_tu_identity_distinguishes_compile_variants() {
        let json = r#"[
          {"directory":"C:/repo/out","file":"C:/repo/a.cc","arguments":["clang++","-DVALUE=1","-c","a.cc"]},
          {"directory":"C:/repo/out","file":"C:/repo/a.cc","arguments":["clang++","-DVALUE=2","-c","a.cc"]}
        ]"#;
        let entries = parse_compile_database(json, "C:/repo/out/compile_commands.json").unwrap();

        let identities = stable_tu_identities(&entries).unwrap();

        assert_ne!(identities[0].tu_key, identities[1].tu_key);
        assert_ne!(identities[0].tu_id, identities[1].tu_id);
    }

    #[test]
    fn discovery_records_missing_compile_database() {
        let root = PathBuf::from(r"C:\definitely-missing-compiler-graph-lab");

        let discovery = discover_compile_database(&root, None);

        assert!(!discovery.found);
        assert_eq!(discovery.compile_db_path, None);
        assert!(discovery
            .diagnostics
            .iter()
            .any(|diag| diag.kind == "compile_db_missing"));
    }
}
