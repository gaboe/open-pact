//! Terminal presentation for the owner-facing commands: step headings and bold text.

use crate::host;
use anyhow::{Context, Result};
use std::io::IsTerminal;
use std::io::Write;

/// Bold output needs a terminal, no `NO_COLOR`, and a console that reads ANSI codes. Windows
/// consoles without virtual-terminal processing print the codes as text, so Windows stays plain.
pub fn styled() -> bool {
    !cfg!(windows)
        && std::io::stdout().is_terminal()
        && std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty())
}

pub fn bold(text: &str, styled: bool) -> String {
    if styled {
        format!("\x1b[1m{text}\x1b[0m")
    } else {
        text.to_string()
    }
}

/// `[2/6] What you agree to`, preceded by an empty line.
pub fn step(n: u8, of: u8, title: &str) {
    println!("\n{}", bold(&format!("[{n}/{of}] {title}"), styled()));
}

pub fn device_code_line(code: &str, styled: bool) -> String {
    bold(&format!("Device code for IT: {code}"), styled)
}

pub(crate) async fn confirm(question: &str) -> Result<bool> {
    let question = question.to_string();
    let input = host::input();
    let (send, receive) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        let mut output = std::io::stdout();
        let result = confirm_from(question, &mut input(), &mut output);
        let _ = send.send(result);
    });
    Ok(receive.await.context("confirmation input stopped")??)
}

fn confirm_from(
    question: String,
    input: &mut impl std::io::BufRead,
    output: &mut impl Write,
) -> std::io::Result<bool> {
    loop {
        write!(output, "{question} [y/N] ")?;
        output.flush()?;
        let mut answer = String::new();
        if input.read_line(&mut answer)? == 0 {
            return Ok(false);
        }
        match answer.trim().to_ascii_lowercase().as_str() {
            "" | "n" | "no" => return Ok(false),
            "y" | "yes" => return Ok(true),
            _ => writeln!(output, "Answer y or n.")?,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bold_wraps_text_only_when_styled() {
        assert_eq!(bold("x", false), "x");
        assert_eq!(bold("x", true), "\x1b[1mx\x1b[0m");
    }

    #[test]
    fn device_code_line_is_bold_only_when_styled() {
        assert_eq!(
            device_code_line("7bfd0e4453f4", false),
            "Device code for IT: 7bfd0e4453f4"
        );
        assert_eq!(
            device_code_line("7bfd0e4453f4", true),
            "\x1b[1mDevice code for IT: 7bfd0e4453f4\x1b[0m"
        );
    }

    #[test]
    fn confirmation_reprompts_until_it_gets_a_valid_yes_or_no() {
        let mut input = std::io::Cursor::new(b"  asi y  \n YES \n".as_slice());
        let mut output = Vec::new();

        assert!(confirm_from("Write open-pact.toml?".into(), &mut input, &mut output).unwrap());
        let output = String::from_utf8(output).unwrap();
        assert_eq!(output.matches("Write open-pact.toml? [y/N] ").count(), 2);
        assert_eq!(output.matches("Answer y or n.\n").count(), 1);
    }

    #[test]
    fn confirmation_accepts_no_and_keeps_empty_input_as_the_default() {
        for (answer, expected) in [(" N \n", false), ("No\n", false), ("\n", false)] {
            let mut input = std::io::Cursor::new(answer.as_bytes());
            let mut output = Vec::new();
            assert_eq!(
                confirm_from("Write open-pact.toml?".into(), &mut input, &mut output).unwrap(),
                expected,
                "{answer:?}"
            );
            assert!(
                !String::from_utf8(output)
                    .unwrap()
                    .contains("Answer y or n.")
            );
        }
    }
}
