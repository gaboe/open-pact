#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration test: a failed step ends the test"
)]
//! Every colour of the desktop apps lives in `runner/src/theme.rs`. A colour written anywhere else
//! stays the same in the dark theme, so it would be unreadable there.

use std::path::{Path, PathBuf};

fn rust_files(folder: &Path, found: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(folder).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, found);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            found.push(path);
        }
    }
}

/// A colour function that takes a number written in the code: `rgb(0x16202b)`, `rgba(0)`,
/// `hsla(0., 0., 0., 1.)`. A call that takes a token, as `rgb(pal().ink)`, is the way to write one.
/// The text is a whole file, so a call that breaks across lines, as `rgba(\n 0)`, is found too.
/// Comments are not code: `rgba(/* x */ 0)` is a call with a number.
fn colour_call_with_literal(text: &str) -> bool {
    colour_call_offset(&without_comments(text)).is_some()
}

/// `text` with every `/* */` and `//` comment blanked out. Each line break stays, and a comment
/// becomes one space, so the line numbers still fit and the code around it stays apart. A comment
/// marker inside a string literal is not a comment.
fn without_comments(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut code = String::with_capacity(text.len());
    let mut i = 0;
    let mut in_string = false;
    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        if in_string {
            code.push(c);
            if c == '\\' {
                code.extend(next);
                i += 1;
            } else if c == '"' {
                in_string = false;
            }
            i += 1;
        } else if c == '"' {
            in_string = true;
            code.push(c);
            i += 1;
        } else if c == '\'' && (next == Some('\\') || chars.get(i + 2) == Some(&'\'')) {
            // A char literal such as `'"'` or `'\n'`, not a lifetime.
            let end = if next == Some('\\') {
                chars
                    .iter()
                    .skip(i + 3)
                    .position(|x| *x == '\'')
                    .map_or(chars.len(), |p| i + 3 + p + 1)
            } else {
                i + 3
            };
            code.extend(&chars[i..end]);
            i = end;
        } else if c == '/' && next == Some('/') {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            code.push(' ');
        } else if c == '/' && next == Some('*') {
            code.push(' ');
            i += 2;
            let mut depth = 1;
            while depth > 0 && i < chars.len() {
                match (chars[i], chars.get(i + 1)) {
                    ('*', Some('/')) => {
                        depth -= 1;
                        i += 2;
                    }
                    ('/', Some('*')) => {
                        depth += 1;
                        i += 2;
                    }
                    ('\n', _) => {
                        code.push('\n');
                        i += 1;
                    }
                    _ => i += 1,
                }
            }
        } else {
            code.push(c);
            i += 1;
        }
    }
    code
}

/// The offset of the first colour call with a number written in the code.
fn colour_call_offset(text: &str) -> Option<usize> {
    ["rgb", "rgba", "hsla", "hsl"].iter().find_map(|call| {
        text.match_indices(call).find_map(|(at, _)| {
            let word_before = text[..at]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_alphanumeric() || c == '_');
            // Rust allows white space between the name and the bracket.
            let arguments = text[at + call.len()..].trim_start().strip_prefix('(')?;
            // Any number of brackets may sit before the number: `rgba((0))`.
            let first = arguments
                .trim_start_matches(|c: char| c == '(' || c.is_whitespace())
                .chars()
                .next();
            // `hsl(` and `hsla(` take no token: any call to them is a literal colour.
            (!word_before && (call.starts_with("hsl") || first.is_some_and(|c| c.is_ascii_digit())))
                .then_some(at)
        })
    })
}

/// `0xRRGGBB`: a hex literal of six digits, or `0xRRGGBBAA`: eight digits on a line that names a
/// colour. Eight digits alone are as likely an OS error code, such as `0x80070057`.
fn hex_colour_at(text: &str) -> bool {
    let names_colour = ["rgba", "colo", "scrim", "alpha"]
        .iter()
        .any(|word| text.to_ascii_lowercase().contains(word));
    let mut rest = text;
    while let Some(at) = rest.find("0x") {
        let digits = rest[at + 2..]
            .chars()
            .take_while(char::is_ascii_hexdigit)
            .count();
        let before_is_word = rest[..at]
            .chars()
            .next_back()
            .is_some_and(|c| c.is_alphanumeric() || c == '_');
        if !before_is_word && (digits == 6 || (digits == 8 && names_colour)) {
            return true;
        }
        rest = &rest[at + 2..];
    }
    false
}

#[test]
fn no_colour_is_written_outside_the_theme_module() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut files = Vec::new();
    for member in ["admin", "client", "runner"] {
        rust_files(&crates.join(member).join("src"), &mut files);
    }
    assert!(files.len() > 10, "the sources were not found");
    let mut found = Vec::new();
    for path in files {
        if path.ends_with("runner/src/theme.rs") {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        let code = without_comments(&text);
        if let Some(at) = colour_call_offset(&code) {
            let number = code[..at].matches('\n').count();
            found.push(format!(
                "{}:{}: {}",
                path.display(),
                number + 1,
                code.lines().nth(number).unwrap_or("").trim()
            ));
        }
        for (number, line) in code.lines().enumerate() {
            if hex_colour_at(line) {
                found.push(format!(
                    "{}:{}: {}",
                    path.display(),
                    number + 1,
                    line.trim()
                ));
            }
        }
    }
    assert!(
        found.is_empty(),
        "colours outside theme.rs:\n{}",
        found.join("\n")
    );
}

#[test]
fn the_scan_knows_a_colour_from_other_hex_numbers() {
    assert!(hex_colour_at("rgb(0xffffff)"));
    assert!(hex_colour_at("let a = 0x16202b;"));
    assert!(!hex_colour_at("let code = 0x0800_0000;"));
    assert!(!hex_colour_at("let flags = 0x0;"));
    assert!(hex_colour_at("scrim: 0x16202b48,"));
    assert!(!hex_colour_at(r#"assert!(error.contains("0x80070057"))"#));
    assert!(!hex_colour_at("let big = 0xdeadbeefcafe;"));
    assert!(!hex_colour_at("x0xffffff"));
}

#[test]
fn the_scan_knows_a_colour_call_with_a_number_from_one_with_a_token() {
    assert!(colour_call_with_literal("div().border_color(rgba(0))"));
    assert!(colour_call_with_literal("let c = rgb(0x16202b);"));
    assert!(colour_call_with_literal("hsla(0., 0., 0., 1.)"));
    assert!(!colour_call_with_literal("div().bg(rgb(pal().ink))"));
    assert!(!colour_call_with_literal("Hsla::from(rgba(p.scrim))"));
    assert!(!colour_call_with_literal("fn xrgb(1)"));
    assert!(colour_call_with_literal("let c = rgba(\n    0,\n);"));
    assert!(colour_call_with_literal("let c = rgb(\n\n  0x16202b);"));
    assert!(!colour_call_with_literal("let c = rgb(\n  pal().ink);"));
    assert!(colour_call_with_literal(
        "let c = rgba(/* transparent */ 0);"
    ));
    assert!(colour_call_with_literal("let c = rgba(// why\n 0);"));
    assert!(colour_call_with_literal("rgba(/* a /* nested */ b */ 0)"));
    assert!(colour_call_with_literal("let c = rgba /* why */ (0);"));
    assert!(colour_call_with_literal("let c = rgb\n    (0x16202b);"));
    assert!(!colour_call_with_literal("let c = rgb (pal().ink);"));
    assert!(!colour_call_with_literal("let rgba = 0;"));
    assert!(!colour_call_with_literal("// rgba(0)\nlet c = 1;"));
    assert!(!colour_call_with_literal("/* rgb(0x16202b) */ let c = 1;"));
    assert!(!colour_call_with_literal("let c = rgb(/* x */ pal().ink);"));
    assert!(colour_call_with_literal(r#"let s = "// x"; rgba(0)"#));
    assert!(colour_call_with_literal("let q = '\"'; /* x */ rgba(0)"));
    assert!(colour_call_with_literal("let c = rgba((0));"));
    assert!(colour_call_with_literal("let c = rgb( ( (0x16202b)));"));
    assert!(!colour_call_with_literal("let c = rgb((pal().ink));"));
}
