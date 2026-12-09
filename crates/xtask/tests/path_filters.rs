//! Checks the path filters of the CI workflows (port of scripts/packaging/check_path_filters.py).
//! Each test keeps the name of its Python test method.
//!
//! GitHub reads a paths list in order. A pattern that matches a changed file sets it in or out,
//! so the last matching pattern wins, and a ! pattern takes files out. A paths-ignore list skips
//! a run when every changed file matches it.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use yaml_rust2::{Yaml, YamlLoader};

const EVENTS: [&str; 2] = ["push", "pull_request"];
const DESKTOP: &str = "desktop.yml";
const CLIENT_WORKFLOWS: [&str; 3] = [
    "windows-checks.yml",
    "windows-packaging.yml",
    "contracts.yml",
];
const CRATES: [&str; 2] = ["crates/open-pact-core", "crates/open-pact-client"];

/// Changes that the client workflows must start for.
const CLIENT_RUNS_FOR: [&str; 9] = [
    "crates/open-pact-client/src/lib.rs",
    "crates/open-pact-core/src/lib.rs",
    "Cargo.lock",
    "Cargo.toml",
    "rust-toolchain.toml",
    "packaging/windows/x.wxs",
    "scripts/packaging/build-msi.ps1",
    ".github/workflows/windows-checks.yml",
    "a-new-top-level-file.txt",
];

/// Changes that the client workflows must skip.
const CLIENT_SKIPS_FOR: [&str; 6] = [
    "crates/open-pact-gateway/src/main.rs",
    "crates/open-pact-witness/src/main.rs",
    "deploy/helm/open-pact/values.yaml",
    "docs/gateway.md",
    "CHANGELOG-draft.md",
    "desktop/crates/runner/src/lib.rs",
];

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

enum Token {
    /// ** crosses folders
    Deep,
    /// * stays in one folder
    Star,
    /// ? is one character that is not a slash
    One,
    Literal(char),
}

/// Translate a GitHub path pattern: ** crosses folders, * and ? do not.
fn tokens(pattern: &str) -> Vec<Token> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '*' && chars.get(i + 1) == Some(&'*') {
            out.push(Token::Deep);
            i += 2;
        } else if chars[i] == '*' {
            out.push(Token::Star);
            i += 1;
        } else if chars[i] == '?' {
            out.push(Token::One);
            i += 1;
        } else {
            out.push(Token::Literal(chars[i]));
            i += 1;
        }
    }
    out
}

fn fits(tokens: &[Token], path: &[char]) -> bool {
    let Some((first, rest)) = tokens.split_first() else {
        return path.is_empty();
    };
    match first {
        Token::Deep => (0..=path.len()).any(|used| fits(rest, &path[used..])),
        Token::Star => {
            let folder = path.iter().position(|c| *c == '/').unwrap_or(path.len());
            (0..=folder).any(|used| fits(rest, &path[used..]))
        }
        Token::One => path.first().is_some_and(|c| *c != '/') && fits(rest, &path[1..]),
        Token::Literal(expected) => path.first() == Some(expected) && fits(rest, &path[1..]),
    }
}

fn pattern_matches(pattern: &str, path: &str) -> bool {
    let path: Vec<char> = path.chars().collect();
    fits(&tokens(pattern), &path)
}

/// True when the last pattern that matches the path is not a negation.
fn list_matches<S: AsRef<str>>(patterns: &[S], path: &str) -> bool {
    let mut matched = false;
    for pattern in patterns {
        let pattern = pattern.as_ref();
        if let Some(negated) = pattern.strip_prefix('!') {
            if pattern_matches(negated, path) {
                matched = false;
            }
        } else if pattern_matches(pattern, path) {
            matched = true;
        }
    }
    matched
}

fn triggers(workflow: &str) -> Yaml {
    let text = fs::read_to_string(root().join(".github/workflows").join(workflow)).unwrap();
    let doc = YamlLoader::load_from_str(&text)
        .unwrap()
        .into_iter()
        .next()
        .unwrap();
    // A YAML 1.2 parser reads the bare key on as a string, not as true.
    doc["on"].clone()
}

fn strings(list: &Yaml) -> Vec<String> {
    list.as_vec()
        .expect("a list of patterns")
        .iter()
        .map(|pattern| pattern.as_str().unwrap().to_string())
        .collect()
}

/// Whether GitHub starts the workflow for this event and these changed files.
fn runs(workflow: &str, event: &str, changed: &[&str]) -> bool {
    let on = triggers(workflow);
    if on
        .as_hash()
        .is_none_or(|map| !map.contains_key(&Yaml::String(event.into())))
    {
        return false;
    }
    let spec = &on[event];
    if !spec["paths"].is_badvalue() {
        let paths = strings(&spec["paths"]);
        return changed.iter().any(|path| list_matches(&paths, path));
    }
    if !spec["paths-ignore"].is_badvalue() {
        let ignored = strings(&spec["paths-ignore"]);
        return changed.iter().any(|path| !list_matches(&ignored, path));
    }
    true
}

/// posixpath.normpath for a relative path.
fn normpath(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if parts.last().is_some_and(|last| *last != "..") {
                    parts.pop();
                } else {
                    parts.push("..");
                }
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        ".".to_string()
    } else {
        parts.join("/")
    }
}

fn rust_files(folder: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(folder).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            out.push(path);
        }
    }
}

/// The paths of include_str!("...") and include_bytes!("...") in a source text.
fn includes(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    for (start, _) in text.match_indices("include_") {
        let rest = &text[start + "include_".len()..];
        let Some(rest) = rest
            .strip_prefix("str!(")
            .or_else(|| rest.strip_prefix("bytes!("))
        else {
            continue;
        };
        let Some(rest) = rest.trim_start().strip_prefix('"') else {
            continue;
        };
        let Some(end) = rest.find('"') else {
            continue;
        };
        if end > 0 && rest[end + 1..].trim_start().starts_with(')') {
            found.push(rest[..end].to_string());
        }
    }
    found
}

/// Files that the core and client compile in from outside their own folder.
fn include_targets() -> BTreeSet<String> {
    let root = root();
    let mut targets = BTreeSet::new();
    for krate in CRATES {
        let mut sources = Vec::new();
        rust_files(&root.join(krate), &mut sources);
        for source in sources {
            let folder = source
                .parent()
                .unwrap()
                .strip_prefix(&root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            for found in includes(&fs::read_to_string(&source).unwrap()) {
                let target = normpath(&format!("{folder}/{found}"));
                if !CRATES.iter().any(|c| target.starts_with(&format!("{c}/"))) {
                    targets.insert(target);
                }
            }
        }
    }
    targets
}

#[track_caller]
fn assert_runs(workflow: &str, changed: &[&str]) {
    for event in EVENTS {
        assert!(
            runs(workflow, event, changed),
            "{workflow} must run for {event} of {changed:?}"
        );
    }
}

#[track_caller]
fn assert_skips(workflow: &str, changed: &[&str]) {
    for event in EVENTS {
        assert!(
            !runs(workflow, event, changed),
            "{workflow} must skip {event} of {changed:?}"
        );
    }
}

#[test]
fn test_include_targets_outside_the_crates_run_desktop_and_client_workflows() {
    let targets = include_targets();
    for wanted in ["examples/manifest.toml", "PAPER.md", "docs/controls.md"] {
        assert!(
            targets.contains(wanted),
            "no include of {wanted}: {targets:?}"
        );
    }
    for target in &targets {
        for workflow in std::iter::once(DESKTOP).chain(CLIENT_WORKFLOWS) {
            assert_runs(workflow, &[target]);
        }
    }
}

#[test]
fn test_client_files_run_each_client_workflow() {
    for path in CLIENT_RUNS_FOR {
        for workflow in CLIENT_WORKFLOWS {
            assert_runs(workflow, &[path]);
        }
    }
}

#[test]
fn test_other_files_skip_each_client_workflow() {
    for path in CLIENT_SKIPS_FOR {
        for workflow in CLIENT_WORKFLOWS {
            assert_skips(workflow, &[path]);
        }
    }
}

#[test]
fn test_a_change_of_only_skipped_files_skips_the_client_workflows() {
    for workflow in CLIENT_WORKFLOWS {
        assert_skips(workflow, &CLIENT_SKIPS_FOR);
    }
}

#[test]
fn test_the_msi_icon_runs_both_windows_workflows_that_build_the_package() {
    for workflow in ["windows-checks.yml", "windows-packaging.yml"] {
        assert_runs(workflow, &["desktop/assets/open-pact.ico"]);
        assert_skips(workflow, &["desktop/assets/other.ico"]);
    }
}

#[test]
fn test_desktop_runs_for_core_and_client_inputs() {
    assert_skips(DESKTOP, &["crates/open-pact-gateway/src/main.rs"]);
    assert_runs(DESKTOP, &["examples/manifest.toml"]);
    assert_runs(DESKTOP, &["crates/open-pact-core/src/lib.rs"]);
}

#[test]
fn test_patterns_apply_in_order() {
    assert!(!list_matches(&["**", "!desktop/**"], "desktop/a.rs"));
    assert!(list_matches(&["!desktop/**", "**"], "desktop/a.rs"));
    assert!(list_matches(
        &["**", "!desktop/**", "desktop/keep.rs"],
        "desktop/keep.rs"
    ));
}

#[test]
fn test_star_stays_in_one_folder_and_double_star_crosses_folders() {
    assert!(pattern_matches("docs/**", "docs/release-notes/v1.md"));
    assert!(!pattern_matches("*.md", "docs/a.md"));
    assert!(pattern_matches("*.md", "a.md"));
    assert!(pattern_matches("a?c", "abc"));
    assert!(!pattern_matches("a?c", "a/c"));
}

#[test]
fn test_a_dot_in_a_pattern_is_literal() {
    assert!(!pattern_matches("PAPER.md", "PAPERxmd"));
}
