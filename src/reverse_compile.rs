use crate::compile_db::{parse_command_words, CompileDbError};
use serde::{Deserialize, Serialize};
use std::error::Error;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

const WSL_EXEC_SCRIPT: &str = "cd \"$1\" && shift && exec \"$@\"";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReverseCompileRequest {
    pub project_root: PathBuf,
    pub compile_db_path: PathBuf,
    pub out_dir: PathBuf,
    pub runner: ReverseCompileRunner,
    pub compiler_override: Option<String>,
}

pub fn verify_compile_graph(
    request: &ReverseCompileRequest,
) -> Result<ReverseCompileOutput, ReverseCompileError> {
    fs::create_dir_all(&request.out_dir).map_err(|source| ReverseCompileError::Io {
        path: request.out_dir.clone(),
        source,
    })?;

    let entries = load_execution_compile_database(&request.compile_db_path)?;
    let mut runs = Vec::new();

    for entry in &entries {
        runs.push(run_syntax_check(request, entry));
    }

    let succeeded_count = runs
        .iter()
        .filter(|run| run.status == ReverseCompileRunStatus::Succeeded)
        .count();
    let failed_count = runs
        .iter()
        .filter(|run| run.status == ReverseCompileRunStatus::Failed)
        .count();
    let skipped_count = runs
        .iter()
        .filter(|run| run.status == ReverseCompileRunStatus::Skipped)
        .count();
    let diagnostics = runs
        .iter()
        .filter(|run| run.status != ReverseCompileRunStatus::Succeeded)
        .map(|run| ReverseCompileDiagnostic {
            severity: if run.status == ReverseCompileRunStatus::Failed {
                "error".to_string()
            } else {
                "warning".to_string()
            },
            kind: run.status.kind_label().to_string(),
            message: run
                .skip_reason
                .as_ref()
                .filter(|message| !message.trim().is_empty())
                .cloned()
                .or_else(|| {
                    run.stderr_excerpt
                        .as_ref()
                        .filter(|message| !message.trim().is_empty())
                        .cloned()
                })
                .unwrap_or_else(|| {
                    format!(
                        "front-end replay parse/sema check ended with status {:?}",
                        run.exit_code
                    )
                }),
            translation_unit: run.translation_unit.clone(),
        })
        .collect::<Vec<_>>();

    let mut assurance_levels = vec![
        "L0 compile_db_well_formed".to_string(),
        "L1 command_sanitized".to_string(),
    ];
    if failed_count == 0 && skipped_count == 0 {
        assurance_levels.push("L2 syntax_semantic_valid".to_string());
    }

    let report = ReverseCompileReport {
        project_root: request.project_root.clone(),
        compile_db_path: request.compile_db_path.clone(),
        runner: request.runner,
        assurance_levels,
        translation_unit_count: entries.len(),
        succeeded_count,
        failed_count,
        skipped_count,
        runs,
        diagnostics,
    };

    let outputs = ReverseCompileOutputPaths::under(&request.out_dir);
    let json = serde_json::to_string_pretty(&report).map_err(ReverseCompileError::Json)?;
    fs::write(&outputs.json, json).map_err(|source| ReverseCompileError::Io {
        path: outputs.json.clone(),
        source,
    })?;
    fs::write(&outputs.markdown, render_reverse_compile_markdown(&report)).map_err(|source| {
        ReverseCompileError::Io {
            path: outputs.markdown.clone(),
            source,
        }
    })?;

    Ok(ReverseCompileOutput { report, outputs })
}

fn run_syntax_check(
    request: &ReverseCompileRequest,
    entry: &ExecutionCompileCommand,
) -> ReverseCompileRun {
    let started = Instant::now();
    let source_exists = host_path_exists(&entry.file, request.runner, HostPathKind::File);
    let working_dir_exists =
        host_path_exists(&entry.directory, request.runner, HostPathKind::Directory);
    let prepared = prepare_syntax_only_invocation(entry, request);

    if prepared.skip_reason.is_some() {
        return ReverseCompileRun {
            translation_unit_index: entry.index,
            translation_unit: entry.file.clone(),
            working_dir: entry.directory.clone(),
            compiler: prepared.compiler,
            compiler_kind: prepared.compiler_kind,
            compiler_wrapper: prepared.compiler_wrapper,
            trusted_compiler: prepared.trusted_compiler,
            arguments: prepared.arguments,
            original_arg_count: prepared.original_arg_count,
            sanitized_arg_count: prepared.sanitized_arg_count,
            removed_flags: prepared.removed_flags,
            added_flags: prepared.added_flags,
            response_files: prepared.response_files,
            source_exists,
            working_dir_exists,
            status: ReverseCompileRunStatus::Skipped,
            skip_reason: prepared.skip_reason,
            exit_code: None,
            stdout_bytes: 0,
            stderr_excerpt: None,
            duration_ms: started.elapsed().as_millis() as u64,
        };
    }

    let program = prepared.compiler.clone();
    let arguments = prepared.arguments.clone();
    let output = match request.runner {
        ReverseCompileRunner::Native => Command::new(&program)
            .args(&arguments)
            .current_dir(&entry.directory)
            .output(),
        ReverseCompileRunner::Wsl => Command::new("wsl")
            .arg("--exec")
            .arg("sh")
            .arg("-c")
            .arg(WSL_EXEC_SCRIPT)
            .arg("sh")
            .arg(&entry.directory)
            .arg(&program)
            .args(&arguments)
            .output(),
    };

    match output {
        Ok(output) => ReverseCompileRun {
            translation_unit_index: entry.index,
            translation_unit: entry.file.clone(),
            working_dir: entry.directory.clone(),
            compiler: program,
            compiler_kind: prepared.compiler_kind,
            compiler_wrapper: prepared.compiler_wrapper,
            trusted_compiler: prepared.trusted_compiler,
            arguments,
            original_arg_count: prepared.original_arg_count,
            sanitized_arg_count: prepared.sanitized_arg_count,
            removed_flags: prepared.removed_flags,
            added_flags: prepared.added_flags,
            response_files: prepared.response_files,
            source_exists,
            working_dir_exists,
            status: if output.status.success() {
                ReverseCompileRunStatus::Succeeded
            } else {
                ReverseCompileRunStatus::Failed
            },
            skip_reason: None,
            exit_code: output.status.code(),
            stdout_bytes: output.stdout.len(),
            stderr_excerpt: stderr_excerpt(&output.stderr),
            duration_ms: started.elapsed().as_millis() as u64,
        },
        Err(source) => ReverseCompileRun {
            translation_unit_index: entry.index,
            translation_unit: entry.file.clone(),
            working_dir: entry.directory.clone(),
            compiler: program,
            compiler_kind: prepared.compiler_kind,
            compiler_wrapper: prepared.compiler_wrapper,
            trusted_compiler: prepared.trusted_compiler,
            arguments,
            original_arg_count: prepared.original_arg_count,
            sanitized_arg_count: prepared.sanitized_arg_count,
            removed_flags: prepared.removed_flags,
            added_flags: prepared.added_flags,
            response_files: prepared.response_files,
            source_exists,
            working_dir_exists,
            status: ReverseCompileRunStatus::Failed,
            skip_reason: None,
            exit_code: None,
            stdout_bytes: 0,
            stderr_excerpt: Some(source.to_string()),
            duration_ms: started.elapsed().as_millis() as u64,
        },
    }
}

fn prepare_syntax_only_invocation(
    entry: &ExecutionCompileCommand,
    request: &ReverseCompileRequest,
) -> PreparedInvocation {
    let original_arg_count = entry.arguments.len();
    let Some(mut compiler) = request
        .compiler_override
        .clone()
        .or_else(|| entry.arguments.first().cloned())
    else {
        return PreparedInvocation::skipped(
            original_arg_count,
            "compile DB entry has no compiler executable".to_string(),
        );
    };

    let mut argument_start = if request.compiler_override.is_some() {
        entry.arguments.get(1..).unwrap_or(&[])
    } else {
        entry.arguments.get(1..).unwrap_or(&[])
    };
    let mut compiler_wrapper = None;
    if is_compiler_wrapper(&compiler) {
        compiler_wrapper = Some(compiler.clone());
        let Some(real_compiler) = argument_start.first().cloned() else {
            return PreparedInvocation::skipped(
                original_arg_count,
                format!("compiler wrapper `{compiler}` has no wrapped compiler"),
            );
        };
        compiler = real_compiler;
        argument_start = argument_start.get(1..).unwrap_or(&[]);
    }

    let family = ReverseCompilerFamily::from_executable(&compiler);
    let compiler_kind = family.label().to_string();
    if let Some(skip_reason) = compiler_skip_reason(&compiler, &request.project_root) {
        return PreparedInvocation {
            compiler,
            compiler_kind,
            compiler_wrapper,
            trusted_compiler: false,
            arguments: argument_start.to_vec(),
            original_arg_count,
            sanitized_arg_count: 0,
            removed_flags: Vec::new(),
            added_flags: Vec::new(),
            response_files: Vec::new(),
            skip_reason: Some(skip_reason),
        };
    }

    match expand_response_files(argument_start, &entry.directory) {
        Ok(expanded) => {
            if let Some(reason) = dangerous_flag_reason(&expanded.arguments) {
                return PreparedInvocation {
                    compiler,
                    compiler_kind,
                    compiler_wrapper,
                    trusted_compiler: false,
                    arguments: expanded.arguments,
                    original_arg_count,
                    sanitized_arg_count: 0,
                    removed_flags: Vec::new(),
                    added_flags: Vec::new(),
                    response_files: expanded.response_files,
                    skip_reason: Some(reason),
                };
            }
            let mut sanitized = strip_output_and_compile_flags(&expanded.arguments, family);
            match family {
                ReverseCompilerFamily::Msvc | ReverseCompilerFamily::ClangCl => {
                    if !sanitized
                        .arguments
                        .iter()
                        .any(|arg| arg.eq_ignore_ascii_case("/Zs"))
                    {
                        sanitized.arguments.push("/Zs".to_string());
                        sanitized.added_flags.push("/Zs".to_string());
                    }
                }
                ReverseCompilerFamily::Clang
                | ReverseCompilerFamily::Gcc
                | ReverseCompilerFamily::Unknown => {
                    if !sanitized.arguments.iter().any(|arg| arg == "-fsyntax-only") {
                        sanitized.arguments.push("-fsyntax-only".to_string());
                        sanitized.added_flags.push("-fsyntax-only".to_string());
                    }
                }
            }
            PreparedInvocation {
                compiler,
                compiler_kind,
                compiler_wrapper,
                trusted_compiler: true,
                sanitized_arg_count: sanitized.arguments.len(),
                arguments: sanitized.arguments,
                original_arg_count,
                removed_flags: sanitized.removed_flags,
                added_flags: sanitized.added_flags,
                response_files: expanded.response_files,
                skip_reason: None,
            }
        }
        Err(reason) => PreparedInvocation {
            compiler,
            compiler_kind,
            compiler_wrapper,
            trusted_compiler: false,
            arguments: argument_start.to_vec(),
            original_arg_count,
            sanitized_arg_count: 0,
            removed_flags: Vec::new(),
            added_flags: Vec::new(),
            response_files: Vec::new(),
            skip_reason: Some(reason),
        },
    }
}

#[cfg(test)]
fn syntax_only_invocation(
    entry: &ExecutionCompileCommand,
    compiler_override: Option<&str>,
) -> Option<(String, Vec<String>)> {
    let request = ReverseCompileRequest {
        project_root: PathBuf::from("."),
        compile_db_path: PathBuf::from("compile_commands.json"),
        out_dir: PathBuf::from("out"),
        runner: ReverseCompileRunner::Native,
        compiler_override: compiler_override.map(str::to_string),
    };
    let prepared = prepare_syntax_only_invocation(entry, &request);
    prepared
        .skip_reason
        .is_none()
        .then_some((prepared.compiler, prepared.arguments))
}

fn strip_output_and_compile_flags(
    arguments: &[String],
    family: ReverseCompilerFamily,
) -> SanitizedArguments {
    let mut stripped = Vec::new();
    let mut removed_flags = Vec::new();
    let mut index = 0;
    while index < arguments.len() {
        let arg = &arguments[index];
        let lower = arg.to_ascii_lowercase();

        if arg == "-c"
            || arg == "-M"
            || arg == "-MM"
            || matches!(arg.as_str(), "-MD" | "-MMD" | "-MP")
            || lower == "/c"
            || lower == "-save-temps"
            || lower.starts_with("-save-temps=")
            || lower == "-ftime-trace"
            || lower.starts_with("-ftime-trace=")
            || lower.starts_with("-fdiagnostics-serialize-file=")
        {
            removed_flags.push(arg.clone());
            index += 1;
            continue;
        }
        if is_two_arg_side_effect_flag(arg, &lower) {
            removed_flags.push(join_removed_flag(arguments, index));
            index += if index + 1 < arguments.len() { 2 } else { 1 };
            continue;
        }
        if lower == "/link" {
            removed_flags.extend(arguments[index..].iter().cloned());
            break;
        }
        if is_joined_side_effect_flag(arg, &lower) {
            removed_flags.push(arg.clone());
            index += 1;
            continue;
        }
        if family == ReverseCompilerFamily::Msvc && lower.starts_with("/showincludes") {
            removed_flags.push(arg.clone());
            index += 1;
            continue;
        }

        stripped.push(arg.clone());
        index += 1;
    }
    SanitizedArguments {
        arguments: stripped,
        removed_flags,
        added_flags: Vec::new(),
    }
}

fn is_two_arg_side_effect_flag(arg: &str, lower: &str) -> bool {
    matches!(
        arg,
        "-o" | "-MF" | "-MT" | "-MQ" | "-MJ" | "--serialize-diagnostics" | "-serialize-diagnostics"
    ) || matches!(
        lower,
        "/fo" | "/fe" | "/fd" | "/fi" | "/fa" | "/fr" | "/sourcedependencies"
    )
}

fn is_joined_side_effect_flag(arg: &str, lower: &str) -> bool {
    arg.starts_with("-o")
        || arg.starts_with("-MF")
        || arg.starts_with("-MT")
        || arg.starts_with("-MQ")
        || arg.starts_with("-MJ")
        || lower.starts_with("/fo")
        || lower.starts_with("/fe")
        || lower.starts_with("/fd")
        || lower.starts_with("/fi")
        || lower.starts_with("/fa")
        || lower.starts_with("/fr")
        || lower.starts_with("/sourcedependencies")
}

fn join_removed_flag(arguments: &[String], index: usize) -> String {
    if let Some(value) = arguments.get(index + 1) {
        format!("{} {}", arguments[index], value)
    } else {
        arguments[index].clone()
    }
}

fn expand_response_files(
    arguments: &[String],
    directory: &str,
) -> Result<ExpandedArguments, String> {
    expand_response_files_inner(arguments, directory, 0, &mut Vec::new())
}

fn expand_response_files_inner(
    arguments: &[String],
    directory: &str,
    depth: usize,
    response_files: &mut Vec<String>,
) -> Result<ExpandedArguments, String> {
    if depth > 8 {
        return Err("response file nesting limit exceeded".to_string());
    }
    let mut expanded = Vec::new();
    for arg in arguments {
        let Some(response_path) = arg.strip_prefix('@').filter(|value| !value.is_empty()) else {
            expanded.push(arg.clone());
            continue;
        };
        if depth > 0 {
            return Err(format!(
                "nested response file `{response_path}` is skipped in strict mode"
            ));
        }
        let execution_path = resolve_execution_path(directory, response_path);
        let host_path = host_path_from_execution_path(&execution_path);
        let contents = fs::read_to_string(&host_path).map_err(|source| {
            format!(
                "failed to read response file `{}`: {}",
                execution_path, source
            )
        })?;
        response_files.push(execution_path.clone());
        let words = parse_command_words(&contents).map_err(|source| {
            format!(
                "failed to parse response file `{}`: {}",
                execution_path, source
            )
        })?;
        let nested = expand_response_files_inner(&words, directory, depth + 1, response_files)?;
        expanded.extend(nested.arguments);
    }
    Ok(ExpandedArguments {
        arguments: expanded,
        response_files: response_files.clone(),
    })
}

fn dangerous_flag_reason(arguments: &[String]) -> Option<String> {
    for (index, arg) in arguments.iter().enumerate() {
        let lower = arg.to_ascii_lowercase();
        if lower == "-fplugin" || lower.starts_with("-fplugin=") {
            return Some(format!("skipped unsafe compiler plugin flag `{arg}`"));
        }
        if lower == "-load" || lower == "-plugin" {
            return Some(format!("skipped unsafe dynamic compiler load flag `{arg}`"));
        }
        if lower == "-xclang" {
            if let Some(next) = arguments.get(index + 1) {
                let next_lower = next.to_ascii_lowercase();
                if next_lower == "-load" || next_lower == "-plugin" {
                    return Some(format!(
                        "skipped unsafe clang frontend flag sequence `-Xclang {next}`"
                    ));
                }
            }
        }
        if let Some(value) = lower.strip_prefix("-xclang=") {
            if value == "-load" || value == "-plugin" {
                return Some(format!("skipped unsafe clang frontend flag `{arg}`"));
            }
        }
    }
    None
}

fn compiler_skip_reason(compiler: &str, project_root: &Path) -> Option<String> {
    let basename = executable_basename(compiler);
    if is_rejected_executable_name(&basename) {
        return Some(format!(
            "skipped untrusted non-compiler executable `{compiler}`"
        ));
    }
    if compiler_has_path_separator(compiler) && !is_execution_absolute(compiler) {
        return Some(format!(
            "skipped project-relative compiler path `{compiler}`"
        ));
    }
    if is_project_local_compiler(compiler, project_root) {
        return Some(format!(
            "skipped project-local compiler executable `{compiler}`"
        ));
    }
    if !is_allowed_compiler_name(&basename) {
        return Some(format!(
            "skipped untrusted compiler executable `{compiler}`"
        ));
    }
    None
}

fn executable_basename(executable: &str) -> String {
    executable
        .replace('\\', "/")
        .rsplit('/')
        .next()
        .unwrap_or(executable)
        .to_ascii_lowercase()
}

fn compiler_has_path_separator(executable: &str) -> bool {
    executable.contains('/') || executable.contains('\\')
}

fn is_compiler_wrapper(executable: &str) -> bool {
    let name = executable_basename(executable);
    let name = name.strip_suffix(".exe").unwrap_or(&name);
    matches!(name, "ccache" | "sccache" | "distcc")
}

fn is_rejected_executable_name(name: &str) -> bool {
    let name = name.strip_suffix(".exe").unwrap_or(name);
    matches!(
        name,
        "sh" | "bash"
            | "zsh"
            | "fish"
            | "python"
            | "python3"
            | "perl"
            | "node"
            | "powershell"
            | "pwsh"
            | "cmd"
            | "cmd.exe"
    )
}

fn is_allowed_compiler_name(name: &str) -> bool {
    let name = name.strip_suffix(".exe").unwrap_or(name);
    matches!(
        name,
        "clang" | "clang++" | "gcc" | "g++" | "cc" | "c++" | "cl" | "clang-cl"
    ) || has_version_suffix(name, "clang-")
        || has_version_suffix(name, "clang++-")
        || has_version_suffix(name, "gcc-")
        || has_version_suffix(name, "g++-")
}

fn has_version_suffix(name: &str, prefix: &str) -> bool {
    name.strip_prefix(prefix)
        .is_some_and(|suffix| suffix.chars().next().is_some_and(|ch| ch.is_ascii_digit()))
}

fn is_project_local_compiler(compiler: &str, project_root: &Path) -> bool {
    if !is_execution_absolute(compiler) {
        return false;
    }
    let compiler_path = host_path_from_execution_path(compiler);
    let project_root = host_path_from_execution_path(&project_root.to_string_lossy());
    let Ok(compiler_path) = fs::canonicalize(&compiler_path) else {
        return false;
    };
    let Ok(project_root) = fs::canonicalize(&project_root) else {
        return false;
    };
    compiler_path.starts_with(project_root)
}

fn host_path_from_execution_path(path: &str) -> PathBuf {
    if cfg!(windows) {
        if let Some(path) = wsl_mount_to_windows_path(path) {
            return path;
        }
    }
    PathBuf::from(path.replace('/', std::path::MAIN_SEPARATOR_STR))
}

fn wsl_mount_to_windows_path(path: &str) -> Option<PathBuf> {
    let path = path.strip_prefix("/mnt/")?;
    let mut parts = path.splitn(2, '/');
    let drive = parts.next()?;
    if drive.len() != 1 || !drive.as_bytes()[0].is_ascii_alphabetic() {
        return None;
    }
    let rest = parts.next().unwrap_or("");
    Some(PathBuf::from(format!(
        "{}:/{}",
        drive.to_ascii_uppercase(),
        rest
    )))
}

fn host_path_exists(path: &str, runner: ReverseCompileRunner, kind: HostPathKind) -> Option<bool> {
    if runner == ReverseCompileRunner::Wsl {
        if cfg!(windows) {
            let path = wsl_mount_to_windows_path(path)?;
            return Some(match kind {
                HostPathKind::File => path.is_file(),
                HostPathKind::Directory => path.is_dir(),
            });
        }
        return None;
    }
    let path = host_path_from_execution_path(path);
    Some(match kind {
        HostPathKind::File => path.is_file(),
        HostPathKind::Directory => path.is_dir(),
    })
}

#[derive(Debug, Clone)]
struct PreparedInvocation {
    compiler: String,
    compiler_kind: String,
    compiler_wrapper: Option<String>,
    trusted_compiler: bool,
    arguments: Vec<String>,
    original_arg_count: usize,
    sanitized_arg_count: usize,
    removed_flags: Vec<String>,
    added_flags: Vec<String>,
    response_files: Vec<String>,
    skip_reason: Option<String>,
}

impl PreparedInvocation {
    fn skipped(original_arg_count: usize, skip_reason: String) -> Self {
        Self {
            compiler: String::new(),
            compiler_kind: "unknown".to_string(),
            compiler_wrapper: None,
            trusted_compiler: false,
            arguments: Vec::new(),
            original_arg_count,
            sanitized_arg_count: 0,
            removed_flags: Vec::new(),
            added_flags: Vec::new(),
            response_files: Vec::new(),
            skip_reason: Some(skip_reason),
        }
    }
}

#[derive(Debug, Clone)]
struct ExpandedArguments {
    arguments: Vec<String>,
    response_files: Vec<String>,
}

#[derive(Debug, Clone)]
struct SanitizedArguments {
    arguments: Vec<String>,
    removed_flags: Vec<String>,
    added_flags: Vec<String>,
}

#[derive(Debug, Clone, Copy)]
enum HostPathKind {
    File,
    Directory,
}

fn load_execution_compile_database(
    path: &Path,
) -> Result<Vec<ExecutionCompileCommand>, ReverseCompileError> {
    let contents = fs::read_to_string(path).map_err(|source| ReverseCompileError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let contents = contents.strip_prefix('\u{feff}').unwrap_or(&contents);
    let raw_entries: Vec<RawCompileCommand> = serde_json::from_str(contents).map_err(|source| {
        ReverseCompileError::CompileDb(CompileDbError::Json {
            path: path.to_path_buf(),
            source,
        })
    })?;
    let base_dir = path
        .parent()
        .map(|path| path.to_string_lossy().replace('\\', "/"))
        .unwrap_or_else(|| ".".to_string());

    raw_entries
        .into_iter()
        .enumerate()
        .map(|(index, raw)| {
            let directory = resolve_execution_path(&base_dir, &raw.directory);
            let file = resolve_execution_path(&directory, &raw.file);
            let arguments = match raw.arguments {
                Some(arguments) => Ok(arguments),
                None => raw
                    .command
                    .as_deref()
                    .ok_or(ReverseCompileError::CompileDb(
                        CompileDbError::MissingCommand { index },
                    ))
                    .and_then(|command| {
                        parse_command_words(command).map_err(|source| {
                            ReverseCompileError::CompileDb(CompileDbError::InvalidCommand {
                                index,
                                source,
                            })
                        })
                    }),
            }?;
            Ok(ExecutionCompileCommand {
                index,
                directory,
                file,
                arguments,
            })
        })
        .collect()
}

/*
 * The code below intentionally keeps path normalization independent from
 * host filesystem canonicalization. WSL compile databases contain /mnt/c/...
 * paths that must remain executable as Linux paths.
 */
fn resolve_execution_path(base: &str, value: &str) -> String {
    if is_execution_absolute(value) {
        return normalize_execution_path(value);
    }
    let base = normalize_execution_path(base);
    normalize_execution_path(&format!("{base}/{value}"))
}

fn is_execution_absolute(value: &str) -> bool {
    let value = value.replace('\\', "/");
    value.starts_with('/')
        || value.starts_with("//")
        || value.as_bytes().get(1).is_some_and(|byte| *byte == b':')
}

fn normalize_execution_path(value: &str) -> String {
    let value = value.replace('\\', "/");
    let mut prefix = String::new();
    let mut rest = value.as_str();
    if rest.starts_with('/') {
        prefix.push('/');
        rest = rest.trim_start_matches('/');
    } else if rest.as_bytes().get(1).is_some_and(|byte| *byte == b':') {
        prefix.push_str(&rest[..2]);
        rest = rest[2..].trim_start_matches('/');
    }

    let mut parts = Vec::new();
    for part in rest.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            if parts.last().copied() != Some("..") && !parts.is_empty() {
                parts.pop();
            } else if prefix.is_empty() {
                parts.push(part);
            }
        } else {
            parts.push(part);
        }
    }

    if prefix.is_empty() {
        parts.join("/")
    } else if parts.is_empty() {
        prefix
    } else if prefix == "/" {
        format!("/{}", parts.join("/"))
    } else {
        format!("{}/{}", prefix, parts.join("/"))
    }
}

fn stderr_excerpt(stderr: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(stderr).replace('\0', "");
    let text = text
        .lines()
        .filter(|line| !line.contains("localhost proxy configuration"))
        .filter(|line| !line.contains("WSL in NAT mode"))
        .collect::<Vec<_>>()
        .join("\n");
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    let mut excerpt = text.lines().take(20).collect::<Vec<_>>().join("\n");
    if excerpt.len() > 4000 {
        excerpt.truncate(4000);
    }
    Some(excerpt)
}

pub fn render_reverse_compile_markdown(report: &ReverseCompileReport) -> String {
    let mut out = String::new();
    out.push_str("# Compile Graph Front-End Replay Verification\n\n");
    out.push_str(&format!(
        "- Project root: `{}`\n",
        report.project_root.display()
    ));
    out.push_str(&format!(
        "- Compile DB: `{}`\n",
        report.compile_db_path.display()
    ));
    out.push_str(&format!("- Runner: `{}`\n", report.runner.label()));
    out.push_str(&format!(
        "- Translation units: {}\n",
        report.translation_unit_count
    ));
    out.push_str(&format!("- Succeeded: {}\n", report.succeeded_count));
    out.push_str(&format!("- Failed: {}\n", report.failed_count));
    out.push_str(&format!("- Skipped: {}\n", report.skipped_count));
    out.push_str(&format!(
        "- Assurance levels: `{}`\n\n",
        report.assurance_levels.join("`, `")
    ));

    out.push_str("## Runs\n\n");
    out.push_str("| status | ms | trusted | tu | compiler | removed | added | skip/stderr |\n");
    out.push_str("| --- | ---: | --- | --- | --- | --- | --- | --- |\n");
    for run in &report.runs {
        out.push_str(&format!(
            "| `{}` | {} | `{}` | `{}` | `{}` | `{}` | `{}` | {} |\n",
            run.status.kind_label(),
            run.duration_ms,
            run.trusted_compiler,
            escape_markdown_table(&run.translation_unit),
            escape_markdown_table(&run.compiler),
            escape_markdown_table(&run.removed_flags.join(", ")),
            escape_markdown_table(&run.added_flags.join(", ")),
            escape_markdown_table(
                run.skip_reason
                    .as_deref()
                    .or(run.stderr_excerpt.as_deref())
                    .unwrap_or("")
            )
        ));
    }
    out
}

fn escape_markdown_table(value: &str) -> String {
    value.replace('|', "\\|").replace('\n', "<br>")
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ReverseCompileRunner {
    Native,
    Wsl,
}

impl ReverseCompileRunner {
    fn label(self) -> &'static str {
        match self {
            ReverseCompileRunner::Native => "native",
            ReverseCompileRunner::Wsl => "wsl",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReverseCompileOutput {
    pub report: ReverseCompileReport,
    pub outputs: ReverseCompileOutputPaths,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReverseCompileOutputPaths {
    pub json: PathBuf,
    pub markdown: PathBuf,
}

impl ReverseCompileOutputPaths {
    pub fn under(out_dir: &Path) -> Self {
        Self {
            json: out_dir.join("compile_graph_verification.json"),
            markdown: out_dir.join("compile_graph_verification.md"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReverseCompileReport {
    pub project_root: PathBuf,
    pub compile_db_path: PathBuf,
    pub runner: ReverseCompileRunner,
    pub assurance_levels: Vec<String>,
    pub translation_unit_count: usize,
    pub succeeded_count: usize,
    pub failed_count: usize,
    pub skipped_count: usize,
    pub runs: Vec<ReverseCompileRun>,
    pub diagnostics: Vec<ReverseCompileDiagnostic>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReverseCompileRun {
    pub translation_unit_index: usize,
    pub translation_unit: String,
    pub working_dir: String,
    pub compiler: String,
    pub compiler_kind: String,
    pub compiler_wrapper: Option<String>,
    pub trusted_compiler: bool,
    pub arguments: Vec<String>,
    pub original_arg_count: usize,
    pub sanitized_arg_count: usize,
    pub removed_flags: Vec<String>,
    pub added_flags: Vec<String>,
    pub response_files: Vec<String>,
    pub source_exists: Option<bool>,
    pub working_dir_exists: Option<bool>,
    pub status: ReverseCompileRunStatus,
    pub skip_reason: Option<String>,
    pub exit_code: Option<i32>,
    pub stdout_bytes: usize,
    pub stderr_excerpt: Option<String>,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ReverseCompileRunStatus {
    Succeeded,
    Failed,
    Skipped,
}

impl ReverseCompileRunStatus {
    fn kind_label(self) -> &'static str {
        match self {
            ReverseCompileRunStatus::Succeeded => "succeeded",
            ReverseCompileRunStatus::Failed => "failed",
            ReverseCompileRunStatus::Skipped => "skipped",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReverseCompileDiagnostic {
    pub severity: String,
    pub kind: String,
    pub message: String,
    pub translation_unit: String,
}

#[derive(Debug, Clone)]
struct ExecutionCompileCommand {
    index: usize,
    directory: String,
    file: String,
    arguments: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct RawCompileCommand {
    directory: String,
    file: String,
    arguments: Option<Vec<String>>,
    command: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReverseCompilerFamily {
    Clang,
    ClangCl,
    Msvc,
    Gcc,
    Unknown,
}

impl ReverseCompilerFamily {
    fn from_executable(executable: &str) -> Self {
        let executable = executable
            .replace('\\', "/")
            .rsplit('/')
            .next()
            .unwrap_or(executable)
            .to_ascii_lowercase();
        if executable.contains("clang-cl") {
            Self::ClangCl
        } else if executable.contains("clang") {
            Self::Clang
        } else if executable == "cl.exe" || executable == "cl" {
            Self::Msvc
        } else if executable.contains("g++")
            || executable.contains("gcc")
            || executable == "cc"
            || executable == "c++"
        {
            Self::Gcc
        } else {
            Self::Unknown
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Clang => "clang",
            Self::ClangCl => "clang_cl",
            Self::Msvc => "msvc",
            Self::Gcc => "gcc",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug)]
pub enum ReverseCompileError {
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    Json(serde_json::Error),
    CompileDb(CompileDbError),
}

impl fmt::Display for ReverseCompileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReverseCompileError::Io { path, source } => {
                write!(
                    f,
                    "reverse compile I/O error at {}: {}",
                    path.display(),
                    source
                )
            }
            ReverseCompileError::Json(source) => {
                write!(f, "reverse compile JSON error: {source}")
            }
            ReverseCompileError::CompileDb(source) => write!(f, "{source}"),
        }
    }
}

impl Error for ReverseCompileError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            ReverseCompileError::Io { source, .. } => Some(source),
            ReverseCompileError::Json(source) => Some(source),
            ReverseCompileError::CompileDb(source) => Some(source),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::{Path, PathBuf};

    #[test]
    fn syntax_only_invocation_drops_outputs_and_compile_only_flag() {
        let entry = ExecutionCompileCommand {
            index: 0,
            directory: "/repo/build".to_string(),
            file: "/repo/src/main.cc".to_string(),
            arguments: vec![
                "clang++".to_string(),
                "-Iinclude".to_string(),
                "-o".to_string(),
                "main.o".to_string(),
                "-MMD".to_string(),
                "-MF".to_string(),
                "main.d".to_string(),
                "-c".to_string(),
                "../src/main.cc".to_string(),
            ],
        };

        let (compiler, arguments) = syntax_only_invocation(&entry, None).unwrap();

        assert_eq!(compiler, "clang++");
        assert_eq!(arguments, ["-Iinclude", "../src/main.cc", "-fsyntax-only"]);
        let prepared = prepare_syntax_only_invocation(&entry, &test_request("/repo"));
        assert!(prepared.trusted_compiler);
        assert!(prepared.removed_flags.iter().any(|flag| flag == "-c"));
        assert!(prepared
            .removed_flags
            .iter()
            .any(|flag| flag == "-o main.o"));
        assert!(prepared
            .removed_flags
            .iter()
            .any(|flag| flag == "-MF main.d"));
        assert_eq!(prepared.added_flags, ["-fsyntax-only"]);
    }

    #[test]
    fn syntax_only_invocation_uses_msvc_zs() {
        let entry = ExecutionCompileCommand {
            index: 0,
            directory: "C:/repo/build".to_string(),
            file: "C:/repo/src/main.cc".to_string(),
            arguments: vec![
                "cl.exe".to_string(),
                "/Iinclude".to_string(),
                "/c".to_string(),
                "../src/main.cc".to_string(),
                "/Fomain.obj".to_string(),
            ],
        };

        let (_compiler, arguments) = syntax_only_invocation(&entry, None).unwrap();

        assert_eq!(arguments, ["/Iinclude", "../src/main.cc", "/Zs"]);
    }

    #[test]
    fn trust_policy_unwraps_ccache_to_trusted_compiler() {
        let entry = ExecutionCompileCommand {
            index: 0,
            directory: "/repo/build".to_string(),
            file: "/repo/src/main.cc".to_string(),
            arguments: vec![
                "ccache".to_string(),
                "clang++".to_string(),
                "-c".to_string(),
                "../src/main.cc".to_string(),
            ],
        };

        let prepared = prepare_syntax_only_invocation(&entry, &test_request("/repo"));

        assert_eq!(prepared.compiler, "clang++");
        assert_eq!(prepared.compiler_wrapper, Some("ccache".to_string()));
        assert!(prepared.trusted_compiler);
        assert!(prepared.skip_reason.is_none());
        assert_eq!(prepared.arguments, ["../src/main.cc", "-fsyntax-only"]);
    }

    #[test]
    fn trust_policy_skips_ccache_wrapped_fake_compiler() {
        let entry = ExecutionCompileCommand {
            index: 0,
            directory: "/repo/build".to_string(),
            file: "/repo/src/main.cc".to_string(),
            arguments: vec![
                "ccache".to_string(),
                "./fake-compiler".to_string(),
                "../src/main.cc".to_string(),
            ],
        };

        let prepared = prepare_syntax_only_invocation(&entry, &test_request("/repo"));

        assert_eq!(prepared.compiler_wrapper, Some("ccache".to_string()));
        assert!(!prepared.trusted_compiler);
        assert!(prepared
            .skip_reason
            .as_deref()
            .is_some_and(|reason| reason.contains("project-relative compiler")));
    }

    #[test]
    fn trust_policy_skips_project_local_fake_compiler_without_running() {
        let root = tempfile_dir("compiler-graph-lab-fake-compiler");
        let source = root.join("main.cc");
        let marker = root.join("SHOULD_NOT_EXIST");
        let fake = root.join(if cfg!(windows) {
            "fake-compiler.cmd"
        } else {
            "fake-compiler"
        });
        fs::write(&source, "int main() { return 0; }\n").unwrap();
        fs::write(
            &fake,
            if cfg!(windows) {
                format!("@echo off\r\necho ran > \"{}\"\r\n", marker.display())
            } else {
                format!("#!/bin/sh\necho ran > '{}'\n", marker.display())
            },
        )
        .unwrap();
        let compile_db = root.join("compile_commands.json");
        fs::write(
            &compile_db,
            format!(
                r#"[{{"directory":"{}","file":"{}","arguments":["{}","{}"]}}]"#,
                slash(&root),
                slash(&source),
                slash(&fake),
                slash(&source)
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

        assert_eq!(output.report.skipped_count, 1);
        assert_eq!(output.report.failed_count, 0);
        assert!(!marker.exists());
        let run = &output.report.runs[0];
        assert_eq!(run.status, ReverseCompileRunStatus::Skipped);
        assert!(!run.trusted_compiler);
        assert!(run
            .skip_reason
            .as_deref()
            .is_some_and(|reason| reason.contains("project-local compiler")));
    }

    #[test]
    fn dangerous_plugin_flags_are_skipped() {
        let entry = ExecutionCompileCommand {
            index: 0,
            directory: "/repo/build".to_string(),
            file: "/repo/src/main.cc".to_string(),
            arguments: vec![
                "clang++".to_string(),
                "-fplugin=evil.so".to_string(),
                "../src/main.cc".to_string(),
            ],
        };

        let prepared = prepare_syntax_only_invocation(&entry, &test_request("/repo"));

        assert!(!prepared.trusted_compiler);
        assert!(prepared
            .skip_reason
            .as_deref()
            .is_some_and(|reason| reason.contains("plugin")));
    }

    #[test]
    fn dangerous_xclang_load_flags_are_skipped() {
        let entry = ExecutionCompileCommand {
            index: 0,
            directory: "/repo/build".to_string(),
            file: "/repo/src/main.cc".to_string(),
            arguments: vec![
                "clang++".to_string(),
                "-Xclang".to_string(),
                "-load".to_string(),
                "evil.so".to_string(),
                "../src/main.cc".to_string(),
            ],
        };

        let prepared = prepare_syntax_only_invocation(&entry, &test_request("/repo"));

        assert!(!prepared.trusted_compiler);
        assert!(prepared
            .skip_reason
            .as_deref()
            .is_some_and(|reason| reason.contains("frontend flag")));
    }

    #[test]
    fn response_file_expands_and_sanitizes_side_effect_flags() {
        let root = tempfile_dir("compiler-graph-lab-rsp-clean");
        fs::write(
            root.join("args.rsp"),
            r#"-I include -o out.o -MF deps.d -MMD ../src/main.cc"#,
        )
        .unwrap();
        let entry = ExecutionCompileCommand {
            index: 0,
            directory: slash(&root),
            file: slash(&root.join("src/main.cc")),
            arguments: vec!["clang++".to_string(), "@args.rsp".to_string()],
        };

        let prepared = prepare_syntax_only_invocation(&entry, &test_request(&root));

        assert!(prepared.skip_reason.is_none());
        assert_eq!(prepared.response_files.len(), 1);
        assert!(prepared.arguments.contains(&"-I".to_string()));
        assert!(prepared.arguments.contains(&"include".to_string()));
        assert!(!prepared.arguments.contains(&"out.o".to_string()));
        assert!(!prepared.arguments.contains(&"deps.d".to_string()));
        assert!(prepared.removed_flags.iter().any(|flag| flag == "-o out.o"));
        assert!(prepared
            .removed_flags
            .iter()
            .any(|flag| flag == "-MF deps.d"));
        assert!(prepared.removed_flags.iter().any(|flag| flag == "-MMD"));
    }

    #[test]
    fn response_file_plugin_flag_is_skipped_after_expansion() {
        let root = tempfile_dir("compiler-graph-lab-rsp-plugin");
        fs::write(
            root.join("args.rsp"),
            r#"-o out.o -MF deps.d -fplugin=evil.so ../src/main.cc"#,
        )
        .unwrap();
        let entry = ExecutionCompileCommand {
            index: 0,
            directory: slash(&root),
            file: slash(&root.join("src/main.cc")),
            arguments: vec!["clang++".to_string(), "@args.rsp".to_string()],
        };

        let prepared = prepare_syntax_only_invocation(&entry, &test_request(&root));

        assert_eq!(prepared.response_files.len(), 1);
        assert!(!prepared.trusted_compiler);
        assert!(prepared
            .skip_reason
            .as_deref()
            .is_some_and(|reason| reason.contains("plugin")));
    }

    #[test]
    fn nested_response_file_is_skipped_in_strict_mode() {
        let root = tempfile_dir("compiler-graph-lab-rsp-nested");
        fs::write(
            root.join("args.rsp"),
            r#"-I include @nested.rsp ../src/main.cc"#,
        )
        .unwrap();
        fs::write(root.join("nested.rsp"), r#"-MF deps.d -o out.o"#).unwrap();
        let entry = ExecutionCompileCommand {
            index: 0,
            directory: slash(&root),
            file: slash(&root.join("src/main.cc")),
            arguments: vec!["clang++".to_string(), "@args.rsp".to_string()],
        };

        let prepared = prepare_syntax_only_invocation(&entry, &test_request(&root));

        assert!(!prepared.trusted_compiler);
        assert!(prepared
            .skip_reason
            .as_deref()
            .is_some_and(|reason| reason.contains("nested response file")));
        assert_eq!(prepared.response_files.len(), 0);
    }

    #[test]
    fn side_effect_flags_are_removed_from_replay_command() {
        let args = vec![
            "-M".to_string(),
            "-MM".to_string(),
            "-MD".to_string(),
            "-MJ".to_string(),
            "cmd.json".to_string(),
            "-save-temps".to_string(),
            "-ftime-trace=trace.json".to_string(),
            "--serialize-diagnostics".to_string(),
            "diag.bin".to_string(),
            "-fdiagnostics-serialize-file=diag2.bin".to_string(),
            "main.cc".to_string(),
        ];

        let sanitized = strip_output_and_compile_flags(&args, ReverseCompilerFamily::Clang);

        assert_eq!(sanitized.arguments, ["main.cc"]);
        for flag in [
            "-M",
            "-MM",
            "-MD",
            "-MJ cmd.json",
            "-save-temps",
            "-ftime-trace=trace.json",
            "--serialize-diagnostics diag.bin",
            "-fdiagnostics-serialize-file=diag2.bin",
        ] {
            assert!(sanitized
                .removed_flags
                .iter()
                .any(|removed| removed == flag));
        }
    }

    #[test]
    fn msvc_side_effect_flags_are_removed_from_replay_command() {
        let args = vec![
            "/c".to_string(),
            "/Fo".to_string(),
            "main.obj".to_string(),
            "/Feapp.exe".to_string(),
            "/Fdvc.pdb".to_string(),
            "/Fi".to_string(),
            "pre.i".to_string(),
            "/Fas".to_string(),
            "/FRbrowse.sbr".to_string(),
            "/sourceDependencies".to_string(),
            "deps.json".to_string(),
            "main.cc".to_string(),
        ];

        let sanitized = strip_output_and_compile_flags(&args, ReverseCompilerFamily::Msvc);

        assert_eq!(sanitized.arguments, ["main.cc"]);
        for flag in [
            "/c",
            "/Fo main.obj",
            "/Feapp.exe",
            "/Fdvc.pdb",
            "/Fi pre.i",
            "/Fas",
            "/FRbrowse.sbr",
            "/sourceDependencies deps.json",
        ] {
            assert!(sanitized
                .removed_flags
                .iter()
                .any(|removed| removed == flag));
        }
    }

    #[test]
    fn wsl_runner_script_uses_positional_arguments() {
        assert_eq!(WSL_EXEC_SCRIPT, "cd \"$1\" && shift && exec \"$@\"");
    }

    #[test]
    fn execution_path_resolution_preserves_wsl_absolute_paths() {
        assert_eq!(
            resolve_execution_path("/mnt/c/build", "/mnt/c/repo/src/main.cc"),
            "/mnt/c/repo/src/main.cc"
        );
        assert_eq!(
            resolve_execution_path("/mnt/c/build", "../src/main.cc"),
            "/mnt/c/src/main.cc"
        );
    }

    fn test_request(root: impl Into<PathBuf>) -> ReverseCompileRequest {
        let root = root.into();
        ReverseCompileRequest {
            project_root: root.clone(),
            compile_db_path: root.join("compile_commands.json"),
            out_dir: root.join("out"),
            runner: ReverseCompileRunner::Native,
            compiler_override: None,
        }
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
}
