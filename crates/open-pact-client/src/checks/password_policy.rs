//! Raises the global minimum password length of this Mac. The app reads and edits the policy as
//! the user, with Apple tools only, and hands root one script. The script holds the new policy as
//! data and the hash of the policy that the app read: root writes it only while the policy still has
//! that hash, and runs no program but Apple system tools by absolute path. No file that a user can
//! write and no program of the user is ever run as root.
#![cfg_attr(
    dylint_lib = "gmac_lints",
    allow(large_file, reason = "split pending; tracked by the 800-line cap")
)]
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use std::io::Write;
use std::process::{Command, Stdio};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use open_pact_core::ControlValue;

const PLUTIL: &str = "/usr/bin/plutil";

/// The largest minimum that is written. A larger number is a typing error of a manifest.
pub const MAX_MIN_LENGTH: i32 = 1000;
const OWN_POLICY_ID: &str = "org.open-pact.password-min-length";
const CONTENT_KEY: &str = "policyCategoryPasswordContent";
const RULE: &str = "policyAttributePassword matches ";

/// What the edit of a policy came to.
#[derive(Debug, PartialEq)]
pub enum Edit {
    /// A length rule already requires this many characters or more: nothing changes.
    Unchanged(i32),
    Changed(Value),
}

/// One entry of the password content of a policy, as far as this module reads it.
enum Rule {
    Other,
    /// A length rule ".{k,}" or ".{k,max}" (also with a trailing "+" or with "^" and "$"): where
    /// the digits of k are in the text, k, and the maximum when the rule has one.
    Length {
        digits: std::ops::Range<usize>,
        min: i32,
        max: Option<i32>,
    },
}

const UNKNOWN_SHAPE: &str =
    "A password rule of the account policy is in a shape that this app does not read.";

fn length_rule(content: &str) -> Result<Rule, String> {
    let Some(raw) = content.strip_prefix(RULE) else {
        return Ok(Rule::Other);
    };
    let pattern = raw
        .trim()
        .strip_prefix('\'')
        .and_then(|rest| rest.strip_suffix('\''))
        .ok_or(UNKNOWN_SHAPE)?;
    let pattern = pattern.trim_start_matches('^').trim_end_matches('$');
    if !pattern.starts_with(".{") {
        return Ok(Rule::Other);
    }
    let (min_text, max_text) = pattern
        .strip_prefix(".{")
        .and_then(|rest| rest.strip_suffix('}').or_else(|| rest.strip_suffix("}+")))
        .and_then(|rest| rest.split_once(','))
        .filter(|(min, max)| {
            !min.is_empty()
                && min.bytes().all(|b| b.is_ascii_digit())
                && max.bytes().all(|b| b.is_ascii_digit())
        })
        .ok_or(UNKNOWN_SHAPE)?;
    let min = min_text.parse::<i32>().map_err(|_| UNKNOWN_SHAPE)?;
    let start = content.find(".{").ok_or(UNKNOWN_SHAPE)? + 2;
    Ok(Rule::Length {
        digits: start..start + min_text.len(),
        min,
        max: max_text.parse().ok(),
    })
}

/// What a rule of the password content says about its length bounds.
enum Bound {
    /// No `{a,b}` bound in the text.
    None,
    /// A single quantified atom over the whole value (`.{a,b}`, `[...]{a,b}`, `\S{a}`, with
    /// `^`, `$` or a trailing `+`): its upper bound, when it has one.
    Whole(Option<i64>),
    /// A bound inside a longer pattern: this app does not guess what it caps.
    Unclear,
}

/// The end of the atom at the start of `pattern`: `.`, `\x` or a bracket class.
fn atom_len(pattern: &str) -> Option<usize> {
    let bytes = pattern.as_bytes();
    match *bytes.first()? {
        b'.' => Some(1),
        // The escaped character may have several bytes: the atom ends after all of them.
        b'\\' => pattern[1..].chars().next().map(|c| 1 + c.len_utf8()),
        b'[' => {
            let mut at = 1;
            if bytes.get(at) == Some(&b'^') {
                at += 1;
            }
            // A `]` right after the opening is a member of the class.
            if bytes.get(at) == Some(&b']') {
                at += 1;
            }
            while at < bytes.len() {
                match bytes[at] {
                    b'\\' => at += 2,
                    b']' => return Some(at + 1),
                    _ => at += 1,
                }
            }
            None
        }
        _ => None,
    }
}

/// Whether the text has a `?` quantifier: one that is not escaped, not quoted, not inside a bracket
/// class and not the lazy or possessive mark of another quantifier (`.*?`). It caps the atom before
/// it at one character, as a `{0,1}` does.
fn has_question_quantifier(content: &str) -> bool {
    let mut chars = content.chars().peekable();
    let mut in_class = false;
    // The last thing read outside a class was a quantifier, so a `?` after it is its mark.
    let mut after_quantifier = false;
    while let Some(c) = chars.next() {
        match c {
            '\\' if chars.peek() == Some(&'Q') && !in_class => {
                chars.next();
                // Everything up to `\E` is text, whatever it holds.
                while let Some(quoted) = chars.next() {
                    if quoted == '\\' && chars.peek() == Some(&'E') {
                        chars.next();
                        break;
                    }
                }
                after_quantifier = false;
            }
            '\\' => {
                chars.next();
                after_quantifier = false;
            }
            '[' if !in_class => {
                in_class = true;
                after_quantifier = false;
                if chars.peek() == Some(&'^') {
                    chars.next();
                }
                // A `]` right after the opening is a member of the class.
                if chars.peek() == Some(&']') {
                    chars.next();
                }
            }
            // A POSIX class (`[:alpha:]`) or its collating forms inside a class closes with its
            // own `]`, which does not close the class.
            '[' if matches!(chars.peek(), Some(':' | '.' | '=')) => {
                let kind = chars.next().unwrap_or(':');
                let mut previous = ' ';
                for inner in chars.by_ref() {
                    if previous == kind && inner == ']' {
                        break;
                    }
                    previous = inner;
                }
            }
            ']' => {
                in_class = false;
                after_quantifier = false;
            }
            '?' if !in_class => {
                if !after_quantifier {
                    return true;
                }
                after_quantifier = false;
            }
            '*' | '+' | '}' if !in_class => after_quantifier = true,
            _ => {
                if !in_class {
                    after_quantifier = false;
                }
            }
        }
    }
    false
}

/// `?`, `{a}`, `{a,}` or `{a,b}` with an optional `+`: the upper bound.
fn bound_of(quantifier: &str) -> Option<Option<i64>> {
    if matches!(quantifier, "?" | "?+") {
        return Some(Some(1));
    }
    let inner = quantifier
        .strip_suffix("}+")
        .or_else(|| quantifier.strip_suffix('}'))?
        .strip_prefix('{')?;
    let digits = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    match inner.split_once(',') {
        None => digits(inner)
            .then(|| inner.parse().ok())
            .flatten()
            .map(Some),
        Some((min, "")) => digits(min).then_some(None),
        Some((min, max)) => (digits(min) && digits(max))
            .then(|| max.parse().ok())
            .flatten()
            .map(Some),
    }
}

fn bound(content: &str) -> Bound {
    let has_bound = content
        .match_indices('{')
        .any(|(at, _)| content[at + 1..].starts_with(|c: char| c.is_ascii_digit()))
        || has_question_quantifier(content);
    if !has_bound {
        return Bound::None;
    }
    let pattern = content
        .strip_prefix(RULE)
        .and_then(|raw| raw.trim().strip_prefix('\''))
        .and_then(|rest| rest.strip_suffix('\''))
        .unwrap_or(content);
    let pattern = pattern.trim_start_matches('^').trim_end_matches('$');
    atom_len(pattern)
        .and_then(|len| bound_of(pattern.get(len..)?))
        .map_or(Bound::Unclear, Bound::Whole)
}

/// The largest length rule of the password content, which is the minimum that the policy enforces.
/// None when it has no length rule.
pub fn enforced_min(policy: &Value) -> Result<Option<i32>, String> {
    let mut longest = None;
    let Some(items) = policy.get(CONTENT_KEY).and_then(Value::as_array) else {
        return Ok(None);
    };
    for item in items {
        let Some(content) = item.get("policyContent").and_then(Value::as_str) else {
            continue;
        };
        if let Rule::Length { min, .. } = length_rule(content)? {
            longest = longest.max(Some(min));
        }
    }
    Ok(longest)
}

fn description(min: i32) -> Value {
    json!({
        "en": format!("Enter a password that is at least {min} characters."),
        "cs": format!("Zadejte heslo o délce alespoň {min} znaků."),
    })
}

/// Raises the length rules of the policy that are below min to min, and never lowers one. A
/// raised rule gets a description with the new number. A policy with no length rule gets one rule
/// of its own, and the array of password content is created when it is missing. A policy that sets
/// a length in a way that the check reads as unknown is an error: nothing is written that the check
/// cannot read back.
pub fn raise_min_length_json(mut policy: Value, min: i32) -> Result<Edit, String> {
    if !(1..=MAX_MIN_LENGTH).contains(&min) {
        return Err(format!("A minimum length of {min} is not valid."));
    }
    let lowered = policy.to_string().to_ascii_lowercase();
    if ["minchars", "minimumlength"]
        .iter()
        .any(|key| lowered.contains(key))
    {
        return Err(
            "The account policy sets a length in a way that this app does not change.".into(),
        );
    }
    if let Some(current) = enforced_min(&policy)?
        && current >= min
    {
        return Ok(Edit::Unchanged(current));
    }
    let contents = policy
        .get(CONTENT_KEY)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|item| item.get("policyContent").and_then(Value::as_str));
    for content in contents {
        match bound(content) {
            Bound::Whole(Some(max)) if max < i64::from(min) => {
                return Err(
                    "A rule of the account policy allows fewer characters than the minimum.".into(),
                );
            }
            Bound::Unclear => return Err(UNKNOWN_SHAPE.into()),
            _ => {}
        }
    }
    let root = policy
        .as_object_mut()
        .ok_or("The account policy is not a dictionary.")?;
    let items = root
        .entry(CONTENT_KEY)
        .or_insert_with(|| Value::Array(Vec::new()))
        .as_array_mut()
        .ok_or(UNKNOWN_SHAPE)?;
    let mut raised = false;
    for item in items.iter_mut() {
        let Some(dict) = item.as_object_mut() else {
            continue;
        };
        let Some(content) = dict.get("policyContent").and_then(Value::as_str) else {
            continue;
        };
        let Rule::Length {
            digits,
            min: at,
            max,
        } = length_rule(content)?
        else {
            continue;
        };
        if at >= min {
            continue;
        }
        if max.is_some_and(|max| max < min) {
            return Err(
                "A length rule of the account policy has a maximum below the minimum.".into(),
            );
        }
        let raised_content = format!(
            "{}{min}{}",
            &content[..digits.start],
            &content[digits.end..]
        );
        dict.insert("policyContent".into(), Value::String(raised_content));
        dict.insert("policyContentDescription".into(), description(min));
        raised = true;
    }
    if !raised {
        let mut own = Map::new();
        own.insert(
            "policyContent".into(),
            Value::String(format!("{RULE}'.{{{min},}}+'")),
        );
        own.insert("policyContentDescription".into(), description(min));
        own.insert(
            "policyIdentifier".into(),
            Value::String(OWN_POLICY_ID.into()),
        );
        items.push(Value::Object(own));
    }
    match enforced_min(&policy)? {
        Some(now) if now >= min => Ok(Edit::Changed(policy)),
        _ => Err("The account policy could not be changed to the new minimum.".into()),
    }
}

/// Reads the account policy.
const READ_RAW: &str = "/usr/bin/pwpolicy getaccountpolicies";
/// Keeps from the first line of the property list on: pwpolicy prints a line of text before it.
const KEEP_PLIST: &str = "/usr/bin/sed -n '/<?xml/,$p'";
/// The app reads the policy with these words. The root script runs the same two steps, the first
/// into a shell variable, so that a failed read is told from a changed policy; the two hashes are of
/// the same bytes.
pub const READ_POLICY: &str = "/usr/bin/pwpolicy getaccountpolicies | /usr/bin/sed -n '/<?xml/,$p'";
/// The scratch folder of root: a fixed parent that only root writes, never `TMPDIR`.
const SCRATCH: &str = "/private/var/tmp/open-pact-pw.XXXXXX";
/// The lock of the script: `shlock` takes it atomically and replaces the file of a process that
/// is gone. `shlock` compares file times in whole seconds, so a lock whose holder ended in the same
/// second can still answer busy once; the owner presses the button again. No change is made for it.
const LOCK: &str = "/var/run/open-pact-pwpolicy.pid";
const WRITE: &str = "/usr/bin/pwpolicy setaccountpolicies \"$d/p.plist\"";
/// The last line of what the root script prints is one of these markers, whatever happened: the
/// script always ends with exit code 0, so that the answer does not depend on an error text.
pub const RESULT_PREFIX: &str = "OPEN_PACT_RESULT=";
pub const RESULT_OK: &str = "ok";
pub const RESULT_POLICY_CHANGED: &str = "policy_changed";
pub const RESULT_BUSY: &str = "busy";
pub const RESULT_FAILED: &str = "failed:";
/// The reason of a failure after which the app cannot tell whether the policy changed.
pub const FAILED_WRITE: &str = "failed:write";
/// The reason of an interrupt after the write began: the app cannot tell whether the policy changed.
pub const FAILED_UNKNOWN: &str = "failed:unknown";

/// The policy as the user reads it.
pub struct Reading {
    pub text: String,
    /// The SHA-256 of exactly these bytes, in lower-case hex.
    pub sha256: String,
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Reads the account policy as the current user.
pub fn read_policy() -> Result<Reading, String> {
    let output = Command::new("/bin/sh")
        .args(["-c", READ_POLICY])
        .stdin(Stdio::null())
        .output()
        .map_err(|error| format!("/bin/sh: {error}"))?;
    if !output.status.success() || !output.stdout.starts_with(b"<?xml") {
        return Err("The account policy could not be read.".into());
    }
    let text = String::from_utf8(output.stdout)
        .map_err(|_| "The account policy is not text.".to_owned())?;
    // The root script reads the policy into a shell variable, which drops the trailing line
    // breaks: both sides hash the text with exactly one.
    let text = format!("{}\n", text.trim_end_matches('\n'));
    Ok(Reading {
        sha256: sha256_hex(text.as_bytes()),
        text,
    })
}

/// Feeds `input` to a program and returns what it printed.
fn pipe(program: &str, args: &[&str], input: &[u8]) -> Result<Vec<u8>, String> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("{program}: {error}"))?;
    let mut stdin = child.stdin.take().ok_or("no stdin")?;
    let input = input.to_vec();
    let writer = std::thread::spawn(move || stdin.write_all(&input));
    let output = child
        .wait_with_output()
        .map_err(|error| format!("{program}: {error}"))?;
    let _ = writer.join();
    if output.status.success() {
        Ok(output.stdout)
    } else {
        Err(format!(
            "{program} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

fn plist_of(text: &str) -> Result<&str, String> {
    let start = text
        .find("<?xml")
        .or_else(|| text.find("<plist"))
        .ok_or("The account policy is not a property list.")?;
    Ok(&text[start..])
}

/// The whole property list of a policy text as JSON, for the edit: what is written back must carry
/// every key of the policy. A Mac converts it with `plutil -convert json`, which refuses a
/// `<date>` or `<data>` value; the tests of other systems read it with the reader of this crate.
fn policy_json_strict(text: &str) -> Result<Value, String> {
    let plist = plist_of(text)?;
    #[cfg(target_os = "macos")]
    {
        let json = pipe(
            PLUTIL,
            &["-convert", "json", "-o", "-", "-"],
            plist.as_bytes(),
        )?;
        serde_json::from_slice(&json)
            .map_err(|error| format!("The account policy is not readable: {error}"))
    }
    #[cfg(not(target_os = "macos"))]
    {
        super::plist_xml::plist_to_json(plist)
    }
}

/// The policy as far as a reading needs it. When `plutil` refuses the text, the plain reader gives
/// only `policyCategoryPasswordContent`, so that a `<date>` or `<data>` value of an unrelated
/// parameter does not hide a valid length rule. Such a policy is never edited: the edit needs the
/// whole policy.
pub(super) fn policy_json(text: &str) -> Result<Value, String> {
    policy_json_strict(text).or_else(|_| {
        let all = super::plist_xml::plist_to_json(plist_of(text)?)?;
        let mut kept = all
            .get(CONTENT_KEY)
            .map_or_else(|| json!({}), |content| json!({ CONTENT_KEY: content }));
        // A length key anywhere else makes the reading unknown, as it does for the whole policy.
        if mentions_other_length_key(&all) {
            kept["minimumLength"] = Value::Null;
        }
        Ok(kept)
    })
}

/// What a policy shows as its minimum length: a number, `none` for a policy with no length
/// rule, `unknown` for one that sets a length in a way that the app does not read. Only the
/// strings of `policyCategoryPasswordContent[].policyContent` are rules; the same words
/// anywhere else in the policy are not.
pub fn shown_min(policy: &Value) -> ControlValue {
    if !policy.is_object() || mentions_other_length_key(policy) {
        return "unknown".into();
    }
    match enforced_min(policy) {
        Ok(Some(longest)) if longest > 0 => longest.into(),
        Ok(_) => "none".into(),
        Err(_) => "unknown".into(),
    }
}

fn mentions_other_length_key(policy: &Value) -> bool {
    let lowered = policy.to_string().to_ascii_lowercase();
    ["minchars", "minimumlength"]
        .iter()
        .any(|key| lowered.contains(key))
}

/// `shown_min` of a `pwpolicy getaccountpolicies` text.
pub(super) fn text_min_length(text: &str) -> ControlValue {
    policy_json(text).map_or_else(|_| "unknown".into(), |policy| shown_min(&policy))
}

/// What the app found out before it asks for the administrator password.
#[derive(Debug, PartialEq)]
pub enum Plan {
    /// A length rule already requires this many characters or more: nothing to do.
    Already(i32),
    /// The new policy, as a property list, the hash of the policy it was made from, and the
    /// minimum that policy enforces now (0 when it has no length rule).
    Change {
        expected_sha256: String,
        plist: Vec<u8>,
        from: i32,
    },
}

/// Reads the policy as the user and makes the edited policy. It never lowers a minimum.
pub fn plan_raise(min: i32) -> Result<Plan, String> {
    if !(1..=MAX_MIN_LENGTH).contains(&min) {
        return Err(format!("A minimum length of {min} is not valid."));
    }
    let before = read_policy()?;
    let value = policy_json_strict(&before.text)?;
    let from = enforced_min(&value)?.unwrap_or(0);
    let value = match raise_min_length_json(value, min)? {
        Edit::Unchanged(current) => return Ok(Plan::Already(current)),
        Edit::Changed(value) => value,
    };
    let plist = pipe(
        PLUTIL,
        &["-convert", "xml1", "-o", "-", "-"],
        value.to_string().as_bytes(),
    )?;
    Ok(Plan::Change {
        expected_sha256: before.sha256,
        plist,
        from,
    })
}

/// The dry run of `plan_raise` for the button of the app: the minimum that this Mac enforces now
/// (0 for no length rule), when the policy can be changed to `min` or already holds it. None when
/// the policy is unreadable, or sets a length in a way that the app does not change.
pub fn editable_min_length(min: i32) -> Option<i32> {
    match plan_raise(min).ok()? {
        Plan::Already(current) => Some(current),
        Plan::Change { from, .. } => Some(from),
    }
}

/// What a read after the write shows.
#[derive(Debug, PartialEq)]
pub enum Proof {
    Met(i32),
    /// The policy reads as this, which is below the minimum.
    Below(String),
    /// The policy could not be read: the result is not confirmed.
    Unreadable,
}

/// Reads the policy back as the user and checks it against `min`.
pub fn prove_min_length(min: i32) -> Proof {
    let Ok(reading) = read_policy() else {
        return Proof::Unreadable;
    };
    let Ok(policy) = policy_json(&reading.text) else {
        return Proof::Unreadable;
    };
    let shown = shown_min(&policy).to_string();
    match shown.parse::<i32>() {
        Ok(now) if now >= min => Proof::Met(now),
        _ => Proof::Below(shown),
    }
}

/// The first lines of the script. The shell of a Mac is bash 3.2 as `sh`: it imports a function
/// from an environment variable `BASH_FUNC_name%%`, and a user can set such a variable for the
/// system. `unset` is a special builtin, so it runs before any function is looked up. The script
/// then uses only special builtins and commands by absolute path.
const PRELUDE: &str = "unset -f echo printf test kill cleanup shlock 2>/dev/null\n\
unset TMPDIR IFS ENV BASH_ENV PERL5LIB PERL5OPT PERLLIB\n\
export PATH=/usr/bin:/bin:/usr/sbin:/sbin\n";

/// The step of the script that stops, with nothing written, when the policy is not the one that
/// the app read. `read` prints the raw policy. A read that fails stops the script with
/// `failed:read`: only a policy that was read and differs is `policy_changed`.
pub fn compare_step(read: &str, expected_sha256: &str) -> String {
    format!(
        "raw=$({read} 2>/dev/null) || {{ result='{RESULT_FAILED}read'; exit 0; }}\n\
         kept=$(/usr/bin/printf '%s\\n' \"$raw\" | {KEEP_PLIST})\n\
         case \"$kept\" in '<?xml'*'<dict/>'*'</plist>'* | '<?xml'*'<dict'*'</dict>'*'</plist>'*) ;; *) result='{RESULT_FAILED}read'; exit 0;; esac\n\
         now=$(/usr/bin/printf '%s\\n' \"$kept\" | /usr/bin/shasum -a 256 | /usr/bin/awk '{{print $1}}')\n\
         if /bin/test \"$now\" != '{expected_sha256}'; then\n  result={RESULT_POLICY_CHANGED}\n  exit 0\nfi\n"
    )
}

/// The script that root runs: it takes a lock, checks that the policy still has the hash that the
/// app read, and writes the new policy that the script carries. It runs only Apple tools, by
/// absolute path, cleans up on every exit, and always ends with exit code 0 and one marker line.
pub fn root_script(expected_sha256: &str, plist: &[u8]) -> Result<String, String> {
    build_script(expected_sha256, plist, READ_RAW, LOCK, SCRATCH, WRITE)
}

fn build_script(
    expected_sha256: &str,
    plist: &[u8],
    read: &str,
    lock: &str,
    scratch: &str,
    write: &str,
) -> Result<String, String> {
    if expected_sha256.len() != 64 || !expected_sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("The hash of the policy is not a SHA-256.".into());
    }
    let compare = compare_step(read, expected_sha256);
    let data = STANDARD.encode(plist);
    Ok(format!(
        "{PRELUDE}\
result='{RESULT_FAILED}script'\n\
d=\n\
have=0\n\
writing=0\n\
lock={lock}\n\
cleanup() {{\n\
  if /bin/test -n \"$d\"; then /bin/rm -rf \"$d\"; fi\n\
  if /bin/test \"$have\" = 1; then /bin/rm -f \"$lock\"; fi\n\
  /bin/echo \"{RESULT_PREFIX}$result\"\n\
  exit 0\n\
}}\n\
trap cleanup EXIT\n\
trap 'if /bin/test \"$writing\" = 1; then result={FAILED_UNKNOWN}; else result={RESULT_FAILED}interrupted; fi; exit 0' HUP INT TERM\n\
err=$(/usr/bin/shlock -f \"$lock\" -p $$ 2>&1) && have=1 || {{\n  if /bin/test -n \"$err\"; then result='{RESULT_FAILED}lock'; else result={RESULT_BUSY}; fi\n  exit 0\n}}\n\
{compare}\
d=$(/usr/bin/mktemp -d {scratch} 2>/dev/null) || {{ result='{RESULT_FAILED}scratch'; exit 0; }}\n\
/usr/bin/base64 -D > \"$d/p.plist\" 2>/dev/null <<'OPEN_PACT_PLIST' || {{ result='{RESULT_FAILED}data'; exit 0; }}\n{data}\nOPEN_PACT_PLIST\n\
writing=1\n\
if {write} >/dev/null 2>&1; then\n  result={RESULT_OK}\nelse\n  result='{FAILED_WRITE}'\nfi\n\
exit 0\n"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEFAULT_POLICY: &str = include_str!("fixtures/pwpolicy_default.json");

    fn default_policy() -> Value {
        serde_json::from_str(DEFAULT_POLICY).unwrap()
    }

    fn changed(policy: Value, min: i32) -> Value {
        match raise_min_length_json(policy, min).unwrap() {
            Edit::Changed(value) => value,
            other => panic!("expected a change, got {other:?}"),
        }
    }

    fn contents(policy: &Value) -> Vec<String> {
        policy[CONTENT_KEY]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|item| item["policyContent"].as_str().map(str::to_owned))
            .collect()
    }

    #[test]
    fn the_default_policy_gets_its_rule_raised_with_a_new_description() {
        assert_eq!(enforced_min(&default_policy()), Ok(Some(4)));
        let set = changed(default_policy(), 12);
        assert_eq!(enforced_min(&set), Ok(Some(12)));
        assert_eq!(
            contents(&set),
            ["policyAttributePassword matches '.{12,}+'"]
        );
        let rule = &set[CONTENT_KEY][0];
        assert_eq!(
            rule["policyIdentifier"],
            "com.apple.defaultpasswordpolicy.fde"
        );
        assert_eq!(
            rule["policyContentDescription"],
            json!({
                "en": "Enter a password that is at least 12 characters.",
                "cs": "Zadejte heslo o délce alespoň 12 znaků."
            })
        );
        assert!(!set.to_string().contains("vier"));
    }

    #[test]
    fn a_policy_without_a_length_rule_gets_one_rule_of_its_own() {
        let policy = json!({CONTENT_KEY: [
            {"policyContent": "policyAttributePassword matches '[0-9]+'", "policyIdentifier": "example.digit"}
        ]});
        assert_eq!(enforced_min(&policy), Ok(None));
        let set = changed(policy, 10);
        assert_eq!(enforced_min(&set), Ok(Some(10)));
        let items = set[CONTENT_KEY].as_array().unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0]["policyIdentifier"], "example.digit");
        assert_eq!(items[1]["policyIdentifier"], OWN_POLICY_ID);
        // A second run finds the rule of its own and raises it; it adds no second one.
        let again = changed(set, 14);
        assert_eq!(again[CONTENT_KEY].as_array().unwrap().len(), 2);
        assert_eq!(enforced_min(&again), Ok(Some(14)));
    }

    #[test]
    fn a_policy_without_the_array_or_with_other_categories_gets_the_array() {
        let other = json!({"policyCategoryAuthentication": []});
        let set = changed(other, 8);
        assert_eq!(enforced_min(&set), Ok(Some(8)));
        assert!(set.get("policyCategoryAuthentication").is_some());
        assert_eq!(enforced_min(&changed(json!({}), 8)), Ok(Some(8)));
        assert_eq!(
            enforced_min(&changed(json!({CONTENT_KEY: []}), 9)),
            Ok(Some(9))
        );
    }

    #[test]
    fn every_length_rule_below_the_minimum_is_raised() {
        let mut policy = default_policy();
        policy[CONTENT_KEY].as_array_mut().unwrap().push(json!({
            "policyContent": "policyAttributePassword matches '^.{6,}$'",
            "policyIdentifier": "example.second"
        }));
        assert_eq!(enforced_min(&policy), Ok(Some(6)));
        let set = changed(policy, 11);
        assert_eq!(
            contents(&set),
            [
                "policyAttributePassword matches '.{11,}+'",
                "policyAttributePassword matches '^.{11,}$'"
            ]
        );
    }

    #[test]
    fn a_rule_that_is_already_higher_is_never_lowered() {
        let policy = changed(default_policy(), 16);
        assert_eq!(
            raise_min_length_json(policy.clone(), 10),
            Ok(Edit::Unchanged(16))
        );
        assert_eq!(raise_min_length_json(policy, 16), Ok(Edit::Unchanged(16)));
        // With a rule above the minimum, nothing changes at all.
        let mut high = default_policy();
        high[CONTENT_KEY].as_array_mut().unwrap().push(json!({
            "policyContent": "policyAttributePassword matches '.{20,}'",
            "policyContentDescription": {"en": "twenty"}
        }));
        assert_eq!(raise_min_length_json(high, 12), Ok(Edit::Unchanged(20)));
    }

    #[test]
    fn rule_text_outside_policy_content_is_not_touched() {
        let policy = json!({CONTENT_KEY: [{
            "policyContent": "policyAttributePassword matches '.{4,}+'",
            "policyParameters": {"note": "policyAttributePassword matches '.{4,}+'"},
            "policyIdentifier": "example.parameters"
        }]});
        let set = changed(policy, 10);
        let rule = &set[CONTENT_KEY][0];
        assert_eq!(
            rule["policyContent"],
            "policyAttributePassword matches '.{10,}+'"
        );
        assert_eq!(
            rule["policyParameters"]["note"],
            "policyAttributePassword matches '.{4,}+'"
        );
        // A rule text that sits only in the parameters is no length rule.
        let only_parameters = json!({CONTENT_KEY: [{
            "policyParameters": {"note": "policyAttributePassword matches '.{4,}+'"}
        }]});
        assert_eq!(enforced_min(&only_parameters), Ok(None));
    }

    #[test]
    fn a_policy_that_the_check_reads_as_unknown_is_refused() {
        let policy = json!({CONTENT_KEY: [], "minChars": 4});
        assert!(raise_min_length_json(policy, 10).is_err());
        let by_value = json!({CONTENT_KEY: [{"policyIdentifier": "example.minimumLength"}]});
        assert!(raise_min_length_json(by_value, 10).is_err());
        let unquoted =
            json!({CONTENT_KEY: [{"policyContent": "policyAttributePassword matches .{4,}"}]});
        assert!(raise_min_length_json(unquoted, 10).is_err());
        let odd =
            json!({CONTENT_KEY: [{"policyContent": "policyAttributePassword matches '.{4,x}'"}]});
        assert!(raise_min_length_json(odd, 10).is_err());
        let capped =
            json!({CONTENT_KEY: [{"policyContent": "policyAttributePassword matches '.{4,8}'"}]});
        assert!(raise_min_length_json(capped, 10).is_err());
        assert!(raise_min_length_json(json!([]), 10).is_err());
        assert!(raise_min_length_json(default_policy(), 0).is_err());
        assert!(raise_min_length_json(default_policy(), MAX_MIN_LENGTH + 1).is_err());
    }

    fn script() -> String {
        root_script(&"ab".repeat(32), b"<plist>it's \"x\" \\ $HOME `id`</plist>").unwrap()
    }

    /// The words of a script outside its data: the lines of the here-document are skipped.
    fn command_words(script: &str) -> Vec<String> {
        let mut words = Vec::new();
        let mut in_data = false;
        for line in script.lines() {
            if in_data {
                in_data = line != "OPEN_PACT_PLIST";
                continue;
            }
            in_data = line.contains("<<'OPEN_PACT_PLIST'");
            words.extend(
                line.split(|c: char| c.is_whitespace() || ";|(){}\"'`$=".contains(c))
                    .filter(|word| !word.is_empty())
                    .map(str::to_owned),
            );
        }
        words
    }

    #[test]
    fn the_script_starts_by_dropping_functions_that_the_environment_could_bring() {
        let script = script();
        assert!(script.starts_with(
            "unset -f echo printf test kill cleanup shlock 2>/dev/null\nunset TMPDIR "
        ));
        assert!(script.contains("export PATH=/usr/bin:/bin:/usr/sbin:/sbin\n"));
    }

    #[test]
    fn the_script_runs_only_special_builtins_and_absolute_binaries() {
        let script = script();
        // The first line names the functions to drop. After it, no bare word is a command that a
        // function of the environment could replace.
        let rest = &script[script.find('\n').unwrap()..];
        let banned = ["echo", "printf", "test", "kill", "[", "]", "shlock"];
        let words = command_words(rest);
        for word in &words {
            assert!(!banned.contains(&word.as_str()), "bare {word}");
        }
        for word in words
            .iter()
            .filter(|word| word.starts_with('/') && !word.contains(':') && !word.starts_with("/<"))
        {
            assert!(
                word.starts_with("/bin/")
                    || word.starts_with("/usr/bin/")
                    || word.starts_with("/var/run/")
                    || word.starts_with("/private/var/tmp/")
                    || word == "/dev/null",
                "{word}"
            );
        }
        // The one bare command words that are left are keywords and special builtins.
        for word in [
            "if", "then", "else", "fi", "exit", "export", "trap", "unset",
        ] {
            assert!(
                words.iter().any(|w| w == word),
                "the script should use the builtin {word}"
            );
        }
        // It never runs a program of this app, and never reads TMPDIR.
        assert!(!script.contains("open-pact-client"));
        assert!(!script.contains("$TMPDIR") && !script.contains("${TMPDIR"));
        assert!(script.contains("/usr/bin/mktemp -d /private/var/tmp/open-pact-pw.XXXXXX"));
        assert!(!script.contains("mktemp -t"));
        assert!(!script.contains("mkdir"));
        for tool in [
            "/bin/test",
            "/bin/rm",
            "/bin/echo",
            "/usr/bin/shlock",
            "/usr/bin/pwpolicy",
            "/usr/bin/sed",
            "/usr/bin/shasum",
            "/usr/bin/awk",
            "/usr/bin/mktemp",
            "/usr/bin/base64",
        ] {
            assert!(script.contains(tool), "{tool}");
        }
    }

    #[test]
    fn the_script_compares_the_hash_before_it_writes_and_cleans_up() {
        let script = script();
        let at = |needle: &str| script.find(needle).unwrap_or_else(|| panic!("{needle}"));
        assert!(at("/usr/bin/shlock") < at("shasum"));
        assert!(at("shasum") < at("setaccountpolicies"));
        assert!(at("result=policy_changed") < at("setaccountpolicies"));
        assert!(at("result=policy_changed") < at("mktemp"));
        assert!(script.contains(&"ab".repeat(32)));
        assert!(script.contains("trap cleanup EXIT"));
        assert!(script.contains("/bin/rm -rf \"$d\""));
        // The lock file is removed only when this script took it.
        assert!(script.contains("if /bin/test \"$have\" = 1; then /bin/rm -f \"$lock\"; fi"));
        assert!(script.contains("lock=/var/run/open-pact-pwpolicy.pid"));
        assert_eq!(script.matches("setaccountpolicies").count(), 1);
        // The last line it prints is the marker, and every path ends with exit code 0.
        assert!(script.contains("/bin/echo \"OPEN_PACT_RESULT=$result\"\nexit 0\n"));
        assert!(!script.contains("exit 3") && !script.contains("exit 7"));
    }

    #[test]
    fn the_new_policy_is_data_that_no_shell_reads() {
        let plist = b"<plist>it's \"x\" \\ $HOME `id` OPEN_PACT_PLIST</plist>";
        let script = root_script(&"cd".repeat(32), plist).unwrap();
        let encoded = STANDARD.encode(plist);
        let heredoc = format!(
            "<<'OPEN_PACT_PLIST' || {{ result='failed:data'; exit 0; }}\n{encoded}\nOPEN_PACT_PLIST\n"
        );
        assert!(script.contains(&heredoc));
        for danger in ["$HOME", "`id`", "it's"] {
            assert!(!script.contains(danger), "{danger} leaks into the script");
        }
        assert_eq!(STANDARD.decode(encoded).unwrap(), plist);
    }

    #[test]
    fn a_hash_that_is_not_a_sha256_is_refused() {
        for bad in [
            "",
            "abc",
            &"g".repeat(64),
            &"a".repeat(65),
            "a'; rm -rf / #",
        ] {
            assert!(root_script(bad, b"x").is_err(), "{bad}");
        }
    }

    #[test]
    fn the_read_step_is_the_same_words_for_the_app_and_for_root() {
        assert!(script().contains(&compare_step(READ_RAW, &"ab".repeat(32))));
        assert_eq!(READ_POLICY, format!("{READ_RAW} | {KEEP_PLIST}"));
        assert!(READ_RAW.contains("/usr/bin/pwpolicy getaccountpolicies"));
    }

    /// Runs a script with sh and a clean environment that carries functions `echo`, `test` and
    /// `cleanup` of an attacker, as bash 3.2 imports them. Gives the exit code and the stdout.
    #[cfg(target_os = "macos")]
    fn run_poisoned(script: &str) -> (i32, String) {
        let output = Command::new("/bin/sh")
            .args(["-c", script])
            .env_clear()
            .env("BASH_FUNC_echo%%", "() { builtin echo PWN; }")
            .env("BASH_FUNC_test%%", "() { builtin echo PWN; return 0; }")
            .env("BASH_FUNC_cleanup%%", "() { builtin echo PWN; }")
            .output()
            .unwrap();
        (
            output.status.code().unwrap(),
            String::from_utf8_lossy(&output.stdout).into_owned(),
        )
    }

    /// The compare step on a fixture file, behind the prelude of the script.
    #[cfg(target_os = "macos")]
    fn compare_on(fixture: &std::path::Path, expected: &str) -> (i32, String) {
        let read = format!("/bin/cat '{}'", fixture.display());
        let script = format!(
            "{PRELUDE}result=none\ntrap '/bin/echo \"end $result\"' EXIT\n{}result=proceeded\n",
            compare_step(&read, expected)
        );
        run_poisoned(&script)
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn the_environment_can_replace_echo_in_a_plain_script_but_not_in_this_one() {
        // The control: the same environment does change a script that uses a bare echo.
        let (_, out) = run_poisoned("echo hello");
        assert!(
            out.contains("PWN"),
            "this macOS does not import functions: {out}"
        );
        let dir = tempfile::tempdir().unwrap();
        let fixture = dir.path().join("policy.plist");
        let text = "<?xml version=\"1.0\"?>\n<plist><dict/></plist>\n";
        std::fs::write(&fixture, text).unwrap();
        let same = sha256_hex(text.as_bytes());
        assert_eq!(compare_on(&fixture, &same), (0, "end proceeded\n".into()));
        // A policy that an administrator changed after the app read it.
        std::fs::write(&fixture, format!("{text}<!-- changed -->\n")).unwrap();
        assert_eq!(
            compare_on(&fixture, &same),
            (0, "end policy_changed\n".into())
        );
        // A policy that cannot be read is a failed read, not a changed policy.
        std::fs::remove_file(&fixture).unwrap();
        assert_eq!(compare_on(&fixture, &same), (0, "end failed:read\n".into()));
    }

    /// The whole script, with the lock, the scratch folder and the write moved into a temporary
    /// folder and the policy read from a fixture: no pwpolicy, no root.
    #[cfg(target_os = "macos")]
    fn run_whole(
        dir: &std::path::Path,
        fixture_text: &str,
        expected: &str,
        write: &str,
    ) -> (i32, String) {
        let fixture = dir.join("policy.plist");
        std::fs::write(&fixture, fixture_text).unwrap();
        let script = build_script(
            expected,
            b"NEW POLICY",
            &format!("/bin/cat '{}'", fixture.display()),
            &format!("{}/lock.pid", dir.display()),
            &format!("{}/scratch.XXXXXX", dir.display()),
            write,
        )
        .unwrap();
        run_poisoned(&script)
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn the_script_always_exits_zero_and_prints_one_marker_as_its_last_line() {
        let text = "<?xml version=\"1.0\"?>\n<plist><dict/></plist>\n";
        let same = sha256_hex(text.as_bytes());
        let out_file = |dir: &std::path::Path| format!("{}/written.plist", dir.display());
        let leftovers = |dir: &std::path::Path| {
            let mut names: Vec<_> = std::fs::read_dir(dir)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            names
        };

        // The policy is the one that the app read: the data is written, the folder is gone.
        let dir = tempfile::tempdir().unwrap();
        let copy = format!("/bin/cp \"$d/p.plist\" '{}'", out_file(dir.path()));
        let (code, out) = run_whole(dir.path(), text, &same, &copy);
        assert_eq!((code, out.as_str()), (0, "OPEN_PACT_RESULT=ok\n"));
        assert_eq!(std::fs::read(out_file(dir.path())).unwrap(), b"NEW POLICY");
        assert_eq!(leftovers(dir.path()), ["policy.plist", "written.plist"]);

        // Another policy: nothing is written.
        let dir = tempfile::tempdir().unwrap();
        let copy = format!("/bin/cp \"$d/p.plist\" '{}'", out_file(dir.path()));
        let (code, out) = run_whole(dir.path(), &format!("{text}<!-- other -->\n"), &same, &copy);
        assert_eq!(
            (code, out.as_str()),
            (0, "OPEN_PACT_RESULT=policy_changed\n")
        );
        assert_eq!(leftovers(dir.path()), ["policy.plist"]);

        // A write that fails, with an error text on stderr that must not hide the marker.
        let dir = tempfile::tempdir().unwrap();
        let (code, out) = run_whole(
            dir.path(),
            text,
            &same,
            "/bin/sh -c '/bin/echo diagnostics >&2; exit 5' --",
        );
        assert_eq!((code, out.as_str()), (0, "OPEN_PACT_RESULT=failed:write\n"));
        assert_eq!(leftovers(dir.path()), ["policy.plist"]);

        // A live process holds the lock: the other change is left alone, and its lock stays.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("lock.pid"),
            format!("{}\n", std::process::id()),
        )
        .unwrap();
        let (code, out) = run_whole(dir.path(), text, &same, "/usr/bin/false");
        assert_eq!((code, out.as_str()), (0, "OPEN_PACT_RESULT=busy\n"));
        assert_eq!(leftovers(dir.path()), ["lock.pid", "policy.plist"]);

        // The lock of a process that is gone is taken over, and removed at the end.
        let dir = tempfile::tempdir().unwrap();
        let mut gone = Command::new("/usr/bin/true").spawn().unwrap();
        let pid = gone.id();
        gone.wait().unwrap();
        std::fs::write(dir.path().join("lock.pid"), format!("{pid}\n")).unwrap();
        // shlock replaces a dead lock only when the file is older than the current second.
        std::thread::sleep(std::time::Duration::from_millis(2100));
        let copy = format!("/bin/cp \"$d/p.plist\" '{}'", out_file(dir.path()));
        let (code, out) = run_whole(dir.path(), text, &same, &copy);
        assert_eq!((code, out.as_str()), (0, "OPEN_PACT_RESULT=ok\n"));
        assert_eq!(leftovers(dir.path()), ["policy.plist", "written.plist"]);
    }

    /// The whole script on a folder: its own lock, scratch folder and write, and any read.
    #[cfg(target_os = "macos")]
    fn run_with(dir: &std::path::Path, read: &str, lock: &str, write: &str) -> (i32, String) {
        let same = sha256_hex(b"<?xml version=\"1.0\"?>\n<plist><dict/></plist>\n");
        let script = build_script(
            &same,
            b"NEW POLICY",
            read,
            lock,
            &format!("{}/scratch.XXXXXX", dir.display()),
            write,
        )
        .unwrap();
        run_poisoned(&script)
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_failed_read_or_lock_is_told_from_a_changed_policy_and_a_busy_lock() {
        let dir = tempfile::tempdir().unwrap();
        let lock = format!("{}/lock.pid", dir.path().display());
        // The read program fails: the pipeline status is not lost.
        let (code, out) = run_with(dir.path(), "/usr/bin/false", &lock, "/usr/bin/true");
        assert_eq!((code, out.as_str()), (0, "OPEN_PACT_RESULT=failed:read\n"));
        // The read program does not exist.
        let (_, out) = run_with(dir.path(), "/nonexistent/pwpolicy", &lock, "/usr/bin/true");
        assert_eq!(out, "OPEN_PACT_RESULT=failed:read\n");
        assert!(!dir.path().join("lock.pid").exists());
        // The lock file cannot be made: an error of shlock, not a lock that a live process holds.
        let missing = format!("{}/no/such/dir/lock.pid", dir.path().display());
        let (code, out) = run_with(dir.path(), "/usr/bin/true", &missing, "/usr/bin/true");
        assert_eq!((code, out.as_str()), (0, "OPEN_PACT_RESULT=failed:lock\n"));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_signal_after_the_write_began_is_unknown_and_before_it_is_interrupted() {
        let text = "<?xml version=\"1.0\"?>\n<plist><dict/></plist>\n";
        let dir = tempfile::tempdir().unwrap();
        let lock = format!("{}/lock.pid", dir.path().display());
        let read = format!("/bin/echo '{}'", text.trim_end());
        let (code, out) = run_with(
            dir.path(),
            &read,
            &lock,
            "/bin/sh -c '/bin/kill -TERM $PPID; /bin/sleep 1' --",
        );
        assert_eq!(
            (code, out.as_str()),
            (0, "OPEN_PACT_RESULT=failed:unknown\n")
        );
        assert!(!dir.path().join("lock.pid").exists());
        // Before the write: the signal comes while the policy is read.
        let (code, out) = run_with(
            dir.path(),
            "/bin/kill -TERM $$; /bin/sleep 1",
            &lock,
            "/usr/bin/true",
        );
        assert_eq!(
            (code, out.as_str()),
            (0, "OPEN_PACT_RESULT=failed:interrupted\n")
        );
    }

    #[test]
    fn a_question_mark_quantifier_caps_the_rule_like_a_bound() {
        let policy = json!({CONTENT_KEY: [
            {"policyContent": "policyAttributePassword matches '.{4,}+'"},
            {"policyContent": "policyAttributePassword matches '[A-Z]?[a-z]?[0-9]?[A-Z]?'"}
        ]});
        assert!(raise_min_length_json(policy, 10).is_err());
        // A `?` inside a class or escaped is a character, not a quantifier.
        let policy = json!({CONTENT_KEY: [
            {"policyContent": "policyAttributePassword matches '.{4,}+'"},
            {"policyContent": "policyAttributePassword matches '[?!]+'"},
            {"policyContent": "policyAttributePassword matches '.*\\?.*'"}
        ]});
        assert!(raise_min_length_json(policy, 10).is_ok());
    }

    #[test]
    fn a_rule_with_a_multibyte_character_is_judged_without_a_panic() {
        // macOS accepts `\é`: the atom is two characters of text, three bytes.
        let policy = json!({CONTENT_KEY: [
            {"policyContent": "policyAttributePassword matches '.{4,}+'"},
            {"policyContent": "policyAttributePassword matches '\\é{4,8}'"}
        ]});
        assert!(raise_min_length_json(policy, 10).is_err());
        let ok = json!({CONTENT_KEY: [
            {"policyContent": "policyAttributePassword matches '.{4,}+'"},
            {"policyContent": "policyAttributePassword matches '\\é{4,80}'"}
        ]});
        assert!(raise_min_length_json(ok, 10).is_ok());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_read_with_xml_but_no_policy_dictionary_is_a_failed_read() {
        let dir = tempfile::tempdir().unwrap();
        let fixture = dir.path().join("policy.plist");
        let text = "<?xml version=\"1.0\"?>\n";
        std::fs::write(&fixture, text).unwrap();
        let same = sha256_hex(text.as_bytes());
        assert_eq!(compare_on(&fixture, &same), (0, "end failed:read\n".into()));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_truncated_plist_is_a_failed_read() {
        let dir = tempfile::tempdir().unwrap();
        let fixture = dir.path().join("policy.plist");
        let text = "<?xml version=\"1.0\"?>\n<plist version=\"1.0\"><dict>";
        std::fs::write(&fixture, text).unwrap();
        let same = sha256_hex(text.as_bytes());
        assert_eq!(compare_on(&fixture, &same), (0, "end failed:read\n".into()));
    }

    #[test]
    fn a_lazy_mark_or_a_posix_class_is_no_cap_and_a_quoted_bracket_hides_none() {
        let with = |rule: &str| {
            json!({CONTENT_KEY: [
                {"policyContent": "policyAttributePassword matches '.{4,}+'"},
                {"policyContent": format!("policyAttributePassword matches '{rule}'")}
            ]})
        };
        for rule in [".*?", "[[:alpha:]?]+"] {
            assert!(raise_min_length_json(with(rule), 10).is_ok(), "{rule}");
        }
        for rule in ["\\Q[abcd\\Ea?b?c?d?", "a?", "[a]?"] {
            assert!(raise_min_length_json(with(rule), 10).is_err(), "{rule}");
        }
    }

    #[test]
    fn a_rule_with_a_cap_below_the_minimum_is_refused_whatever_its_text() {
        for content in [
            "policyAttributePassword matches '[A-Za-z]{4,8}'",
            "policyAttributePassword matches '^[a-z0-9]{1,9}$'",
            "policyAttributePassword matches '.{4,8}'",
            "policyAttributePassword matches '(.{1,5})x'",
        ] {
            let policy = json!({CONTENT_KEY: [
                {"policyContent": "policyAttributePassword matches '.{4,}+'"},
                {"policyContent": content}
            ]});
            assert!(raise_min_length_json(policy, 10).is_err(), "{content}");
        }
        // A cap that holds the minimum, an open quantifier and a count are no cap.
        let policy = json!({CONTENT_KEY: [
            {"policyContent": "policyAttributePassword matches '.{4,}+'"},
            {"policyContent": "policyAttributePassword matches '[a-z]{2,40}'"},
            {"policyContent": "policyAttributePassword matches '[a-z]{3,}'"}
        ]});
        assert!(raise_min_length_json(policy, 10).is_ok());
        // A bound is a cap of the whole password only on a single quantified atom; any other
        // pattern with a bound is refused, not guessed.
        for (content, refused) in [
            ("[A-Z]{2,2}[a-z]{8,8}", true),
            ("[A-Za-z]{8}", true),
            (".{4,8}", true),
            ("^\\S{1,9}$", true),
            (".{4,40}", false),
        ] {
            let policy = json!({CONTENT_KEY: [
                {"policyContent": "policyAttributePassword matches '.{4,}+'"},
                {"policyContent": format!("policyAttributePassword matches '{content}'")}
            ]});
            assert_eq!(
                raise_min_length_json(policy, 10).is_err(),
                refused,
                "{content}"
            );
        }
        // Nothing is needed when the minimum is already enforced, whatever else is capped.
        let held = json!({CONTENT_KEY: [
            {"policyContent": "policyAttributePassword matches '.{12,}+'"},
            {"policyContent": "policyAttributePassword matches '[a-z]{1,3}'"}
        ]});
        assert_eq!(raise_min_length_json(held, 10), Ok(Edit::Unchanged(12)));
    }

    #[test]
    fn a_date_or_data_value_in_an_unrelated_parameter_does_not_hide_the_length_rule() {
        for value in ["<date>2020-01-01T00:00:00Z</date>", "<data>AAEC</data>"] {
            let text = format!(
                "<?xml version=\"1.0\"?>\n<plist version=\"1.0\"><dict><key>policyCategoryPasswordContent</key><array><dict><key>policyContent</key><string>policyAttributePassword matches &apos;.{{12,}}+&apos;</string></dict></array><key>other</key>{value}</dict></plist>\n"
            );
            assert_eq!(text_min_length(&text).to_string(), "12", "{value}");
        }
    }

    #[test]
    fn a_length_key_beside_a_date_value_still_makes_the_reading_unknown() {
        let text = "<?xml version=\"1.0\"?>\n<plist version=\"1.0\"><dict><key>policyCategoryPasswordContent</key><array><dict><key>policyContent</key><string>policyAttributePassword matches &apos;.{4,}+&apos;</string></dict></array><key>minimumLength</key><integer>16</integer><key>other</key><date>2020-01-01T00:00:00Z</date></dict></plist>\n";
        assert_eq!(text_min_length(text).to_string(), "unknown");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_read_without_a_property_list_is_a_failed_read_not_a_changed_policy() {
        let dir = tempfile::tempdir().unwrap();
        let fixture = dir.path().join("policy.txt");
        std::fs::write(&fixture, "Getting global account policies\n").unwrap();
        let (_, out) = compare_on(&fixture, &"ab".repeat(32));
        assert_eq!(out, "end failed:read\n");
    }

    #[test]
    fn only_policy_content_strings_of_the_password_category_are_rules() {
        let nested = json!({CONTENT_KEY: [{
            "policyContent": "policyAttributePassword matches '.{4,}+'",
            "policyParameters": {"policyContent": "policyAttributePassword matches '.{16,}+'"}
        }]});
        assert_eq!(shown_min(&nested).to_string(), "4");
        let elsewhere = json!({
            "policyCategoryAuthenticationContent": [{"policyContent": "policyAttributePassword matches '.{16,}+'"}],
            CONTENT_KEY: [{"policyContent": "policyAttributePassword matches '.{4,}+'"}]
        });
        assert_eq!(shown_min(&elsewhere).to_string(), "4");
        assert_eq!(shown_min(&json!({})).to_string(), "none");
        assert_eq!(shown_min(&json!([])).to_string(), "unknown");
        assert_eq!(
            shown_min(&json!({CONTENT_KEY: [], "minChars": 4})).to_string(),
            "unknown"
        );
    }

    #[test]
    fn the_text_of_a_policy_reads_like_its_json() {
        let text = "Getting global account policies\n<?xml version=\"1.0\"?>\n<plist version=\"1.0\"><dict><key>policyCategoryPasswordContent</key><array><dict><key>policyContent</key><string>policyAttributePassword matches &apos;.{12,}+&apos;</string><key>policyParameters</key><dict><key>policyContent</key><string>policyAttributePassword matches &apos;.{40,}+&apos;</string></dict></dict></array></dict></plist>\n";
        assert_eq!(text_min_length(text).to_string(), "12");
        assert_eq!(text_min_length("no plist").to_string(), "unknown");
    }

    /// The reader of the tests of other systems and `plutil` give the same JSON.
    #[cfg(target_os = "macos")]
    #[test]
    fn the_plain_reader_gives_the_json_of_plutil() {
        let xml = pipe(
            PLUTIL,
            &["-convert", "xml1", "-o", "-", "-"],
            changed(default_policy(), 12).to_string().as_bytes(),
        )
        .unwrap();
        let text = String::from_utf8(xml).unwrap();
        assert_eq!(
            super::super::plist_xml::plist_to_json(&text).unwrap(),
            policy_json(&text).unwrap()
        );
    }

    /// The edited policy converts to a plist that the check of the app reads as the new minimum.
    #[cfg(target_os = "macos")]
    #[test]
    fn the_edited_policy_reads_back_as_the_new_minimum_through_plutil() {
        let plist = pipe(
            PLUTIL,
            &["-convert", "xml1", "-o", "-", "-"],
            changed(default_policy(), 12).to_string().as_bytes(),
        )
        .unwrap();
        let text = String::from_utf8(plist).unwrap();
        assert_eq!(text_min_length(&text).to_string(), "12");
        assert_eq!(enforced_min(&policy_json(&text).unwrap()), Ok(Some(12)));
    }
}
