//! A text for the owner that holds scripts for IT.
//!
//! A fix, a refusal or a failure often says what is wrong in plain words and then holds a PowerShell
//! block or a command line that IT runs. The client builds such a text from its parts, so the cause
//! and the scripts stay apart from the start: the command line prints all of it (`Display`, and the
//! `status --json` fields keep the same text), and an app that shows the cause to the owner and the
//! scripts only to IT asks for each part.

use std::fmt;
use std::ops::Deref;

use serde::{Serialize, Serializer};

#[derive(Clone, Debug, PartialEq, Eq)]
enum Part {
    /// A sentence for the owner.
    Say(String),
    /// A script for IT. `lead` tells IT what to do with it ("Install it from an elevated ...:") and
    /// may be empty. `inline` puts the lead on the line of the sentence before it.
    Script {
        lead: String,
        body: String,
        inline: bool,
    },
    /// A word that links two parts ("Then run:"). Only the full text has it.
    Joint(String),
}

/// The parts of a text, and the full text that they make.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ItText {
    parts: Vec<Part>,
    text: String,
}

impl ItText {
    /// A text of one sentence for the owner.
    pub fn say(sentence: impl Into<String>) -> Self {
        Self::default().then_say(sentence)
    }

    /// A text of one script with its lead.
    pub fn script(lead: impl Into<String>, body: impl Into<String>) -> Self {
        Self::default().then_script(lead, body)
    }

    /// A text of one script whose lead follows a sentence on the same line.
    pub fn script_inline(lead: impl Into<String>, body: impl Into<String>) -> Self {
        Self::default().then_script_inline(lead, body)
    }

    pub fn then_say(mut self, sentence: impl Into<String>) -> Self {
        self.parts.push(Part::Say(sentence.into()));
        self.render()
    }

    pub fn then_script(mut self, lead: impl Into<String>, body: impl Into<String>) -> Self {
        self.parts.push(Part::Script {
            lead: lead.into(),
            body: body.into(),
            inline: false,
        });
        self.render()
    }

    pub fn then_script_inline(mut self, lead: impl Into<String>, body: impl Into<String>) -> Self {
        self.parts.push(Part::Script {
            lead: lead.into(),
            body: body.into(),
            inline: true,
        });
        self.render()
    }

    /// `link` and then `next`: the link is in the full text and never in the cause.
    pub fn then(mut self, link: impl Into<String>, next: ItText) -> Self {
        self.parts.push(Part::Joint(link.into()));
        self.parts.extend(next.parts);
        self.render()
    }

    /// The parts of `next` after the parts of this text, with no link.
    pub fn and(mut self, next: ItText) -> Self {
        self.parts.extend(next.parts);
        self.render()
    }

    fn render(mut self) -> Self {
        let mut out = String::new();
        for part in &self.parts {
            match part {
                Part::Say(sentence) => {
                    if !out.is_empty() {
                        out.push('\n');
                    }
                    out.push_str(sentence);
                }
                Part::Joint(link) => {
                    if !out.is_empty() {
                        out.push('\n');
                    }
                    out.push_str(link);
                }
                Part::Script { lead, body, inline } => {
                    if !out.is_empty() {
                        out.push(if *inline && !lead.is_empty() {
                            ' '
                        } else {
                            '\n'
                        });
                    }
                    if !lead.is_empty() {
                        out.push_str(lead);
                        out.push('\n');
                    }
                    out.push_str(body);
                }
            }
        }
        self.text = out;
        self
    }

    /// The sentences for the owner, without any script, its lead or a link.
    pub fn cause(&self) -> String {
        self.parts
            .iter()
            .filter_map(|part| match part {
                Part::Say(sentence) => Some(sentence.as_str()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// The sentences for the owner and the lead of each script, one line each, without any script
    /// body or link: what a screen shows when the scripts wait elsewhere.
    pub fn advice(&self) -> String {
        self.parts
            .iter()
            .filter_map(|part| match part {
                Part::Say(sentence) => Some(sentence.as_str()),
                Part::Script { lead, .. } if !lead.is_empty() => Some(lead.as_str()),
                _ => None,
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Each script with its lead, for IT.
    pub fn scripts(&self) -> Vec<String> {
        self.parts
            .iter()
            .filter_map(|part| match part {
                Part::Script { lead, body, .. } if lead.is_empty() => Some(body.clone()),
                Part::Script { lead, body, .. } => Some(format!("{lead}\n{body}")),
                _ => None,
            })
            .collect()
    }

    /// This text as an error.
    pub fn into_error(self) -> anyhow::Error {
        anyhow::Error::new(ItError(self))
    }

    pub fn has_script(&self) -> bool {
        self.parts
            .iter()
            .any(|part| matches!(part, Part::Script { .. }))
    }
}

impl Deref for ItText {
    type Target = str;

    fn deref(&self) -> &str {
        &self.text
    }
}

impl fmt::Display for ItText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

impl Serialize for ItText {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.text)
    }
}

impl From<&str> for ItText {
    fn from(sentence: &str) -> Self {
        Self::say(sentence)
    }
}

impl From<String> for ItText {
    fn from(sentence: String) -> Self {
        Self::say(sentence)
    }
}

/// An error whose text has a script for IT. It reads as the full text everywhere, so the command
/// line shows all of it. [`failure_of`] splits it.
#[derive(Debug)]
pub struct ItError(pub ItText);

impl fmt::Display for ItError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ItError {}

/// A change of the computer-wide task that needs administrator rights. The error says so by its
/// type, so an app never guesses it from the words. It holds the cause and the script, and it is the
/// one link of the chain that says them: it has no source, so a chain that prints every link (`{:#}`)
/// prints the text once.
#[derive(Debug)]
pub struct AdministratorNeeded(pub ItError);

impl fmt::Display for AdministratorNeeded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl std::error::Error for AdministratorNeeded {}

/// The refusal of an invitation. Its text is the advice, and its script is the gateway answer for
/// IT. An app shows the cause alone and keeps the answer in its Details for IT.
#[derive(Debug)]
pub struct InvitationRefused(pub ItError);

impl fmt::Display for InvitationRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl std::error::Error for InvitationRefused {}

/// The error of a refused invitation, with its advice and its gateway answer.
pub fn invitation_refusal(text: ItText) -> anyhow::Error {
    anyhow::Error::new(InvitationRefused(ItError(text)))
}

/// True when the error is the refusal of an invitation.
pub fn is_invitation_refused(error: &anyhow::Error) -> bool {
    error
        .chain()
        .any(|link| link.downcast_ref::<InvitationRefused>().is_some())
}

/// True when the error is the refusal of a change that needs administrator rights.
pub fn is_administrator_needed(error: &anyhow::Error) -> bool {
    error
        .chain()
        .any(|link| link.downcast_ref::<AdministratorNeeded>().is_some())
}

/// What an error says to the owner, and the scripts that it holds for IT.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Failure {
    pub cause: String,
    pub scripts: Vec<String>,
}

/// The error without its scripts: the text of each link of the chain, where a link that holds a
/// script gives its cause only, and the scripts of those links.
pub fn failure_of(error: &anyhow::Error) -> Failure {
    let mut causes = Vec::new();
    let mut scripts = Vec::new();
    for link in error.chain() {
        let it_error = link
            .downcast_ref::<AdministratorNeeded>()
            .map(|needed| &needed.0)
            .or_else(|| {
                link.downcast_ref::<InvitationRefused>()
                    .map(|refused| &refused.0)
            })
            .or_else(|| link.downcast_ref::<ItError>());
        match it_error {
            Some(error) => {
                let cause = error.0.cause();
                if !cause.is_empty() {
                    causes.push(cause);
                }
                scripts.extend(error.0.scripts());
            }
            None => causes.push(link.to_string()),
        }
    }
    Failure {
        cause: causes.join(": "),
        scripts,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_full_text_reads_as_it_always_did_and_the_parts_stay_apart() {
        let text = ItText::say("The machine client is not installed at C:\\x.")
            .then_script_inline("Install it from an elevated prompt:", "& {\nBLOCK\n}")
            .then_say("If you just installed an update, restart Windows.");
        assert_eq!(
            &*text,
            "The machine client is not installed at C:\\x. Install it from an elevated prompt:\n& {\nBLOCK\n}\nIf you just installed an update, restart Windows."
        );
        assert_eq!(
            text.cause(),
            "The machine client is not installed at C:\\x.\nIf you just installed an update, restart Windows."
        );
        assert_eq!(
            text.scripts(),
            ["Install it from an elevated prompt:\n& {\nBLOCK\n}"]
        );
        assert!(text.has_script());
        assert!(!ItText::say("plain").has_script());
    }

    #[test]
    fn a_link_is_in_the_full_text_only_and_a_bare_command_has_no_lead() {
        let fix = ItText::say("The client is old.").then_script_inline("Upgrade it:", "BLOCK");
        let text = fix.then(
            "Then run:",
            ItText::script("", "& 'x' schedule on --system"),
        );
        assert_eq!(
            &*text,
            "The client is old. Upgrade it:\nBLOCK\nThen run:\n& 'x' schedule on --system"
        );
        assert_eq!(text.cause(), "The client is old.");
        assert_eq!(
            text.scripts(),
            ["Upgrade it:\nBLOCK", "& 'x' schedule on --system"]
        );
        let bare = ItText::script("", "& 'x' schedule on --system");
        assert_eq!(&*bare, "& 'x' schedule on --system");
        assert_eq!(bare.cause(), "");
    }

    #[test]
    fn an_error_chain_gives_its_cause_and_its_scripts_apart() {
        let fix = ItText::say("Not installed.").then_script_inline("Install it:", "BLOCK");
        let error = fix
            .clone()
            .into_error()
            .context("The job was not installed");
        assert_eq!(
            format!("{error:#}"),
            "The job was not installed: Not installed. Install it:\nBLOCK"
        );
        let failure = failure_of(&error);
        assert_eq!(failure.cause, "The job was not installed: Not installed.");
        assert_eq!(failure.scripts, ["Install it:\nBLOCK"]);
        // An error with no script is its own text.
        let plain = failure_of(&anyhow::anyhow!("plain"));
        assert_eq!(plain.cause, "plain");
        assert!(plain.scripts.is_empty());
    }

    #[test]
    fn the_json_of_a_text_is_its_full_text() {
        let text = ItText::say("a").then_script("lead:", "body");
        assert_eq!(
            serde_json::to_string(&text).unwrap(),
            "\"a\\nlead:\\nbody\""
        );
    }

    /// A chain that prints every link says the refusal once, and the app still splits the cause from
    /// the script (verify8 B-P3-3).
    #[test]
    fn an_administrator_refusal_prints_its_text_once() {
        let text = ItText::say("Changing the computer-wide task needs administrator rights.")
            .then_script(
                "Run this exact command from an elevated PowerShell prompt:",
                "& { x }",
            );
        let error = anyhow::Error::new(AdministratorNeeded(ItError(text.clone())));
        let printed = format!("{error:#}");
        assert_eq!(printed, text.to_string());
        assert_eq!(
            printed.matches("Changing the computer-wide task").count(),
            1
        );
        assert!(is_administrator_needed(&error));
        let failure = failure_of(&error);
        assert_eq!(
            failure.cause,
            "Changing the computer-wide task needs administrator rights."
        );
        assert_eq!(failure.scripts.len(), 1);
    }
}
