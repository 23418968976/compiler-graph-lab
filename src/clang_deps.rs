use crate::compile_db::normalize_path;
use crate::model::{CompilerFamily, DependencyScan, LabDiagnostic, TranslationUnit};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

pub fn scan_translation_unit_dependencies(tu: &TranslationUnit) -> DependencyScan {
    let clang = clang_executable_for(tu);
    let Some(clang) = clang else {
        return DependencyScan {
            translation_unit: tu.source_path.clone(),
            dependencies: Vec::new(),
            diagnostics: vec![LabDiagnostic::warning(
                "clang_missing",
                "clang or clang++ was not found; dependency scan skipped",
            )
            .with_translation_unit(tu.source_path.clone())],
        };
    };

    if tu.compiler.family == CompilerFamily::ClangCl {
        return scan_translation_unit_dependencies_with_clang_cl(tu, clang);
    }

    let mut args = dependency_args(tu);
    args.push(tu.source_path.to_string_lossy().into_owned());

    let output = Command::new(&clang)
        .args(&args)
        .current_dir(&tu.working_dir)
        .output();

    let output = match output {
        Ok(output) => output,
        Err(source) => {
            return DependencyScan {
                translation_unit: tu.source_path.clone(),
                dependencies: Vec::new(),
                diagnostics: vec![LabDiagnostic::warning(
                    "clang_dependency_scan_failed",
                    format!("failed to execute {}: {source}", clang.display()),
                )
                .with_translation_unit(tu.source_path.clone())],
            };
        }
    };

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return DependencyScan {
            translation_unit: tu.source_path.clone(),
            dependencies: Vec::new(),
            diagnostics: vec![LabDiagnostic::warning(
                "clang_dependency_scan_failed",
                format!(
                    "clang dependency scan exited with {}: {stderr}",
                    output.status
                ),
            )
            .with_translation_unit(tu.source_path.clone())],
        };
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut diagnostics = Vec::new();
    let dependencies = parse_makefile_dependencies(&stdout)
        .into_iter()
        .filter_map(|path| {
            let resolved = resolve_dependency_path(&tu.working_dir, &path);
            if resolved == tu.source_path {
                None
            } else {
                Some(resolved)
            }
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();

    if dependencies.is_empty() {
        diagnostics.push(
            LabDiagnostic::warning(
                "dependency_scan_empty",
                "clang dependency scan produced no non-system dependencies",
            )
            .with_translation_unit(tu.source_path.clone()),
        );
    }

    DependencyScan {
        translation_unit: tu.source_path.clone(),
        dependencies,
        diagnostics,
    }
}

fn scan_translation_unit_dependencies_with_clang_cl(
    tu: &TranslationUnit,
    clang_cl: PathBuf,
) -> DependencyScan {
    let mut args = dependency_args_clang_cl(tu);
    args.push(tu.source_path.to_string_lossy().into_owned());

    let output = Command::new(&clang_cl)
        .args(&args)
        .current_dir(&tu.working_dir)
        .output();

    let output = match output {
        Ok(output) => output,
        Err(source) => {
            return DependencyScan {
                translation_unit: tu.source_path.clone(),
                dependencies: Vec::new(),
                diagnostics: vec![LabDiagnostic::warning(
                    "clang_dependency_scan_failed",
                    format!("failed to execute {}: {source}", clang_cl.display()),
                )
                .with_translation_unit(tu.source_path.clone())],
            };
        }
    };

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return DependencyScan {
            translation_unit: tu.source_path.clone(),
            dependencies: Vec::new(),
            diagnostics: vec![LabDiagnostic::warning(
                "clang_dependency_scan_failed",
                format!(
                    "clang-cl dependency scan exited with {}: {stderr}",
                    output.status
                ),
            )
            .with_translation_unit(tu.source_path.clone())],
        };
    }

    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stderr),
        String::from_utf8_lossy(&output.stdout)
    );
    let dependencies = parse_clang_cl_show_includes(&combined)
        .into_iter()
        .filter_map(|path| {
            let resolved = resolve_dependency_path(&tu.working_dir, &path);
            if resolved == tu.source_path {
                None
            } else {
                Some(resolved)
            }
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    let diagnostics = if dependencies.is_empty() {
        vec![LabDiagnostic::warning(
            "dependency_scan_empty",
            "clang-cl dependency scan produced no non-system dependencies",
        )
        .with_translation_unit(tu.source_path.clone())]
    } else {
        Vec::new()
    };

    DependencyScan {
        translation_unit: tu.source_path.clone(),
        dependencies,
        diagnostics,
    }
}

pub fn scan_project_dependencies(units: &[TranslationUnit]) -> Vec<DependencyScan> {
    units
        .iter()
        .map(scan_translation_unit_dependencies)
        .collect()
}

pub fn parse_makefile_dependencies(text: &str) -> Vec<PathBuf> {
    let logical = join_makefile_continuations(text);
    let Some((_, deps)) = split_target_and_dependencies(&logical) else {
        return Vec::new();
    };

    parse_makefile_words(deps)
        .into_iter()
        .map(PathBuf::from)
        .collect()
}

fn clang_executable_for(tu: &TranslationUnit) -> Option<PathBuf> {
    if matches!(
        tu.compiler.family,
        CompilerFamily::Clang | CompilerFamily::ClangCl
    ) {
        let executable = PathBuf::from(&tu.compiler.executable);
        if executable.is_file() || command_exists(&executable) {
            return Some(executable);
        }
    }

    let family = tu.compiler.family;
    let preferred = match family {
        CompilerFamily::Clang
        | CompilerFamily::ClangCl
        | CompilerFamily::Gcc
        | CompilerFamily::Unknown => {
            if is_probably_cxx(&tu.source_path) {
                "clang++"
            } else {
                "clang"
            }
        }
        CompilerFamily::Msvc => {
            if is_probably_cxx(&tu.source_path) {
                "clang++"
            } else {
                "clang"
            }
        }
    };

    find_executable(preferred).or_else(|| {
        if preferred == "clang++" {
            find_executable("clang")
        } else {
            find_executable("clang++")
        }
    })
}

fn find_executable(name: &str) -> Option<PathBuf> {
    if let Ok(path) = std::env::var(format!(
        "COMPILER_GRAPH_LAB_{}",
        name.to_ascii_uppercase().replace('+', "X")
    )) {
        let path = PathBuf::from(path);
        if path.is_file() {
            return Some(path);
        }
    }

    let candidates = [
        PathBuf::from(name),
        PathBuf::from(format!("{name}.exe")),
        PathBuf::from(format!(r"C:\Program Files\LLVM\bin\{name}.exe")),
    ];
    for candidate in candidates {
        if candidate.components().count() > 1 {
            if candidate.is_file() {
                return Some(candidate);
            }
        } else if command_exists(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn command_exists(command: &Path) -> bool {
    Command::new(command)
        .arg("--version")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

fn dependency_args(tu: &TranslationUnit) -> Vec<String> {
    let mut args = Vec::new();
    let mut iter = tu.arguments.iter().skip(1).peekable();

    while let Some(arg) = iter.next() {
        if arg == "-c"
            || arg == "/c"
            || arg == "--"
            || arg == "-M"
            || arg == "-MM"
            || arg == "-MD"
            || arg == "-MMD"
        {
            continue;
        }
        if matches!(arg.as_str(), "-o" | "-MF" | "-MT" | "-MQ" | "/Fo" | "/Fe") {
            let _ = iter.next();
            continue;
        }
        if arg.starts_with("-o")
            || arg.starts_with("-MF")
            || arg.starts_with("-MT")
            || arg.starts_with("-MQ")
            || arg.starts_with("/Fo")
            || arg.starts_with("/Fe")
        {
            continue;
        }
        if !looks_like_option(arg)
            && resolve_dependency_path(&tu.working_dir, Path::new(arg)) == tu.source_path
        {
            continue;
        }
        args.push(arg.clone());
    }

    args.push("-MM".to_string());
    args.push("-E".to_string());
    args.push("-MT".to_string());
    args.push("__compiler_graph_lab__".to_string());
    args
}

fn dependency_args_clang_cl(tu: &TranslationUnit) -> Vec<String> {
    let mut args = Vec::new();
    let mut iter = tu.arguments.iter().skip(1).peekable();

    while let Some(arg) = iter.next() {
        if matches!(arg.as_str(), "-c" | "/c" | "--" | "/showIncludes") {
            continue;
        }
        if matches!(
            arg.as_str(),
            "-o" | "-MF" | "-MT" | "-MQ" | "/Fo" | "/Fe" | "/Fd"
        ) {
            let _ = iter.next();
            continue;
        }
        if arg.starts_with("-o")
            || arg.starts_with("-MF")
            || arg.starts_with("-MT")
            || arg.starts_with("-MQ")
            || arg.starts_with("/Fo")
            || arg.starts_with("/Fe")
            || arg.starts_with("/Fd")
        {
            continue;
        }
        if !looks_like_option(arg)
            && resolve_dependency_path(&tu.working_dir, Path::new(arg)) == tu.source_path
        {
            continue;
        }
        args.push(arg.clone());
    }

    args.push("/showIncludes".to_string());
    args.push("/E".to_string());
    args
}

pub fn parse_clang_cl_show_includes(text: &str) -> Vec<PathBuf> {
    const PREFIX: &str = "Note: including file:";
    text.lines()
        .filter_map(|line| {
            let (_, path) = line.split_once(PREFIX)?;
            let path = path.trim();
            (!path.is_empty()).then(|| PathBuf::from(path))
        })
        .collect()
}

fn resolve_dependency_path(working_dir: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        normalize_path(path)
    } else {
        normalize_path(working_dir.join(path))
    }
}

fn join_makefile_continuations(text: &str) -> String {
    let mut result = String::new();
    for line in text.lines() {
        let trimmed = line.trim_end();
        if let Some(without_backslash) = trimmed.strip_suffix('\\') {
            result.push_str(without_backslash.trim_end());
            result.push(' ');
        } else {
            result.push_str(trimmed);
            result.push('\n');
        }
    }
    result
}

fn split_target_and_dependencies(text: &str) -> Option<(&str, &str)> {
    let mut escaped = false;
    for (index, ch) in text.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' => escaped = true,
            ':' => return Some((&text[..index], &text[index + ch.len_utf8()..])),
            _ => {}
        }
    }
    None
}

fn parse_makefile_words(text: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' => {
                if let Some(next) = chars.peek().copied() {
                    if next.is_whitespace() || next == '\\' {
                        current.push(chars.next().expect("peeked character exists"));
                    } else {
                        current.push(ch);
                    }
                } else {
                    current.push(ch);
                }
            }
            ch if ch.is_whitespace() => {
                if !current.is_empty() {
                    words.push(std::mem::take(&mut current));
                }
            }
            _ => current.push(ch),
        }
    }
    if !current.is_empty() {
        words.push(current);
    }
    words
}

fn is_probably_cxx(path: &Path) -> bool {
    let extension = path
        .extension()
        .and_then(|extension| extension.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    matches!(
        extension.as_str(),
        "cc" | "cpp" | "cxx" | "c++" | "hpp" | "hxx" | "hh"
    )
}

fn looks_like_option(value: &str) -> bool {
    value.starts_with('-') || value.starts_with('/')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_depfile_with_line_continuations() {
        let deps = parse_makefile_dependencies(
            "main.o: C:\\\\repo\\\\src\\\\main.cc \\\n C:\\\\repo\\\\include\\\\a.hpp \\\n C:\\\\repo\\\\include\\\\b.hpp\n",
        );

        assert_eq!(deps.len(), 3);
        assert_eq!(deps[1], PathBuf::from(r"C:\repo\include\a.hpp"));
        assert_eq!(deps[2], PathBuf::from(r"C:\repo\include\b.hpp"));
    }

    #[test]
    fn parses_escaped_spaces() {
        let deps =
            parse_makefile_dependencies("main.o: src/file\\ with\\ spaces.cc include/a.hpp\n");

        assert_eq!(deps[0], PathBuf::from("src/file with spaces.cc"));
        assert_eq!(deps[1], PathBuf::from("include/a.hpp"));
    }

    #[test]
    fn parses_clang_cl_show_includes() {
        let deps = parse_clang_cl_show_includes(
            "Note: including file: C:\\repo\\include\\a.hpp\nNote: including file: C:\\repo\\include\\b.hpp\n",
        );

        assert_eq!(
            deps,
            vec![
                PathBuf::from(r"C:\repo\include\a.hpp"),
                PathBuf::from(r"C:\repo\include\b.hpp"),
            ]
        );
    }
}
