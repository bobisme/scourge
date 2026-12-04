//! The documentation check's view of README.md and docs/ (M2.12, bn-38z).
//!
//! Every shell example in those files carries a marker on the line before its
//! fence that says how the check proves it runs:
//!
//! - `<!-- doc-check: demo -->`: run by `documented_demo_examples_run_on_a_fresh_demo`
//!   (`just demo-check`) in a fresh directory, with a file's demo examples
//!   in order in one shell. A demo example whose commands are
//!   `./checker/scourge` is the recipient's: it runs after them, in a jail
//!   over the export the demo produced (bn-160r).
//! - `<!-- doc-check: just RECIPE -->`: needs more than the demo (an operator
//!   runtime, a recipient jail, host pins); the named native recipe runs it.
//! - `<!-- doc-check: host -->`: a host or developer command that invokes no
//!   `scourge`; only its shell syntax is checked.

#![allow(dead_code)]

use std::path::{Path, PathBuf};

pub fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

/// README.md, then every Markdown file under docs/ in path order.
pub fn markdown_files() -> Vec<PathBuf> {
    fn walk(dir: &Path, files: &mut Vec<PathBuf>) {
        let mut entries: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        entries.sort();
        for path in entries {
            if path.is_dir() {
                walk(&path, files);
            } else if path.extension().is_some_and(|ext| ext == "md") {
                files.push(path);
            }
        }
    }
    let root = repo_root();
    let mut files = vec![root.join("README.md")];
    walk(&root.join("docs"), &mut files);
    files
}

#[derive(Debug, Clone)]
pub struct Fence {
    /// 1-based line of the opening fence.
    pub line: usize,
    pub lang: String,
    /// The `doc-check` marker on the nearest non-blank line above the fence.
    pub marker: Option<String>,
    /// The body with the fence's own indentation removed.
    pub body: String,
}

impl Fence {
    pub fn is_shell(&self) -> bool {
        matches!(self.lang.as_str(), "sh" | "bash" | "shell" | "console")
    }

    /// Whether every command of this example is the recipient's checker,
    /// run in the export directory rather than beside the workspace.
    pub fn is_recipient(&self) -> bool {
        let lines = logical_lines(&self.body);
        !lines.is_empty()
            && lines
                .iter()
                .all(|line| line.starts_with("./checker/scourge "))
    }
}

pub fn fences(text: &str) -> Vec<Fence> {
    let lines: Vec<&str> = text.lines().collect();
    let mut fences = Vec::new();
    let mut index = 0;
    while index < lines.len() {
        let trimmed = lines[index].trim_start();
        let Some(lang) = trimmed.strip_prefix("```") else {
            index += 1;
            continue;
        };
        let indent = lines[index].len() - trimmed.len();
        let marker = lines[..index]
            .iter()
            .rev()
            .find(|line| !line.trim().is_empty())
            .and_then(|line| {
                line.trim()
                    .strip_prefix("<!-- doc-check: ")?
                    .strip_suffix(" -->")
                    .map(str::to_owned)
            });
        let open = index;
        let mut body = String::new();
        index += 1;
        while index < lines.len() && lines[index].trim() != "```" {
            let line = lines[index];
            body.push_str(line.get(indent..).unwrap_or(line.trim_start()));
            body.push('\n');
            index += 1;
        }
        assert!(index < lines.len(), "unclosed fence at line {}", open + 1);
        fences.push(Fence {
            line: open + 1,
            lang: lang.trim().to_owned(),
            marker,
            body,
        });
        index += 1;
    }
    fences
}

/// The text outside fences, for inline code spans.
pub fn prose(text: &str) -> String {
    let mut prose = String::new();
    let mut inside = false;
    for line in text.lines() {
        if line.trim_start().starts_with("```") {
            inside = !inside;
            continue;
        }
        if !inside {
            prose.push_str(line);
            prose.push('\n');
        }
    }
    prose
}

/// Logical lines of a shell body: backslash continuations joined, comments
/// that start a line dropped.
pub fn logical_lines(body: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut current = String::new();
    for line in body.lines() {
        if let Some(head) = line.strip_suffix('\\') {
            current.push_str(head);
            current.push(' ');
            continue;
        }
        current.push_str(line);
        let line = std::mem::take(&mut current);
        if !line.trim_start().starts_with('#') && !line.trim().is_empty() {
            lines.push(line.trim().to_owned());
        }
    }
    lines
}

/// The arguments of each `scourge` (or `./checker/scourge`) invocation that
/// starts a logical line, up to the first unquoted pipe, redirection, list or
/// comment operator. The words are still shell text.
pub fn scourge_invocations(body: &str) -> Vec<String> {
    logical_lines(body)
        .into_iter()
        .filter_map(|line| {
            let rest = line
                .strip_prefix("scourge ")
                .or_else(|| line.strip_prefix("./checker/scourge "))?;
            let (mut single, mut double) = (false, false);
            let mut end = rest.len();
            for (at, character) in rest.char_indices() {
                match character {
                    '\'' if !double => single = !single,
                    '"' if !single => double = !double,
                    '|' | '>' | '<' | ';' | '&' | '#' if !single && !double => {
                        end = at;
                        break;
                    }
                    _ => {}
                }
            }
            Some(rest[..end].trim().to_owned())
        })
        .collect()
}

/// Whether `name` is a recipe in the justfile.
pub fn just_recipe_exists(name: &str) -> bool {
    let justfile = std::fs::read_to_string(repo_root().join("justfile")).unwrap();
    justfile.lines().any(|line| {
        line.strip_prefix(name)
            .is_some_and(|rest| rest.starts_with(':') || rest.starts_with(' '))
    })
}
