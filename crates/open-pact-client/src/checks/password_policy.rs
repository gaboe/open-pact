//! Raises the global minimum password length of this Mac. The app reads and edits the policy as
//! the user, with Apple tools only, and hands root one script. The script holds the new policy as
//! data and the hash of the policy that the app read: root writes it only while the policy still has
//! that hash, and runs no program but Apple system tools by absolute path. No file that a user can
//! write and no program of the user is ever run as root.
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use std::io::Write;
use std::process::{Command, Stdio};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use super::macos_v3::parse_pwpolicy_min_length;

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

/// Reads the account policy and keeps from the first line of the property list on: pwpolicy
/// prints a line of text before it. The root script runs the same words, so the two hashes are of
/// the same bytes.
pub const READ_POLICY: &str = "/usr/bin/pwpolicy getaccountpolicies | /usr/bin/sed -n '/<?xml/,$p'";
/// The scratch folder of root: a fixed parent that only root writes, never `TMPDIR`.
const SCRATCH: &str = "/private/var/tmp/open-pact-pw.XXXXXX";
const LOCK: &str = "/var/run/open-pact-pwpolicy.lock";
/// What the script prints when the policy is not the one that the app read, and its exit code.
pub const POLICY_CHANGED: &str = "POLICY_CHANGED";
pub const EXIT_POLICY_CHANGED: i32 = 3;
/// What the script prints when another change holds the lock, and its exit code.
pub const ANOTHER_CHANGE: &str = "ANOTHER_CHANGE_RUNNING";
pub const EXIT_ANOTHER_CHANGE: i32 = 4;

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

/// What the app found out before it asks for the administrator password.
#[derive(Debug, PartialEq)]
pub enum Plan {
    /// A length rule already requires this many characters or more: nothing to do.
    Already(i32),
    /// The new policy, as a property list, and the hash of the policy it was made from.
    Change {
        expected_sha256: String,
        plist: Vec<u8>,
    },
}

/// Reads the policy as the user and makes the edited policy. It never lowers a minimum.
pub fn plan_raise(min: i32) -> Result<Plan, String> {
    if !(1..=MAX_MIN_LENGTH).contains(&min) {
        return Err(format!("A minimum length of {min} is not valid."));
    }
    let before = read_policy()?;
    match parse_pwpolicy_min_length(&before.text).to_string().as_str() {
        "unknown" => {
            return Err(
                "The account policy is in a shape that this app does not read, so it is not changed."
                    .into(),
            );
        }
        shown if shown.parse::<i32>().is_ok_and(|current| current >= min) => {
            return Ok(Plan::Already(shown.parse().unwrap_or(min)));
        }
        _ => {}
    }
    let converted = pipe(
        PLUTIL,
        &["-convert", "json", "-o", "-", "-"],
        before.text.as_bytes(),
    )?;
    let value: Value = serde_json::from_slice(&converted)
        .map_err(|error| format!("The account policy is not readable: {error}"))?;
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
    })
}

/// The minimum that this Mac enforces now, read fresh as the user, for the button of the app: a
/// number, or 0 when the policy has no length rule. None when the policy is unreadable or in a
/// shape that the app does not change.
pub fn fresh_min_length() -> Option<i32> {
    let shown = parse_pwpolicy_min_length(&read_policy().ok()?.text).to_string();
    match shown.as_str() {
        "none" => Some(0),
        other => other.parse().ok(),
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
    let shown = parse_pwpolicy_min_length(&reading.text).to_string();
    match shown.parse::<i32>() {
        Ok(now) if now >= min => Proof::Met(now),
        _ => Proof::Below(shown),
    }
}

/// The step of the script that stops, with nothing written, when the policy is not the one that
/// the app read. `read` prints the policy.
pub fn compare_step(read: &str, expected_sha256: &str) -> String {
    format!(
        "now=$({read} | /usr/bin/shasum -a 256 | /usr/bin/awk '{{print $1}}')\n\
         if [ \"$now\" != '{expected_sha256}' ]; then\n  echo {POLICY_CHANGED}\n  exit {EXIT_POLICY_CHANGED}\nfi\n"
    )
}

/// The script that root runs: it takes a lock, checks that the policy still has the hash that the
/// app read, and writes the new policy that the script carries. It runs only Apple tools, by
/// absolute path, and cleans up on every exit.
pub fn root_script(expected_sha256: &str, plist: &[u8]) -> Result<String, String> {
    if expected_sha256.len() != 64 || !expected_sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("The hash of the policy is not a SHA-256.".into());
    }
    let compare = compare_step(READ_POLICY, expected_sha256);
    let data = STANDARD.encode(plist);
    Ok(format!(
        "export PATH=/usr/bin:/bin:/usr/sbin:/sbin\n\
unset TMPDIR\n\
lock={LOCK}\n\
d=\n\
have=0\n\
cleanup() {{\n  [ -n \"$d\" ] && /bin/rm -rf \"$d\"\n  [ \"$have\" = 1 ] && /bin/rm -rf \"$lock\"\n  return 0\n}}\n\
trap cleanup EXIT\n\
trap 'exit 130' HUP INT TERM\n\
if ! /bin/mkdir \"$lock\" 2>/dev/null; then\n\
  old=$(/bin/cat \"$lock/pid\" 2>/dev/null)\n\
  if [ -n \"$old\" ] && ! kill -0 \"$old\" 2>/dev/null; then\n\
    /bin/rm -rf \"$lock\"\n\
    /bin/mkdir \"$lock\" 2>/dev/null || {{ echo {ANOTHER_CHANGE}; exit {EXIT_ANOTHER_CHANGE}; }}\n\
  else\n    echo {ANOTHER_CHANGE}\n    exit {EXIT_ANOTHER_CHANGE}\n  fi\nfi\n\
have=1\n\
echo $$ > \"$lock/pid\"\n\
{compare}\
d=$(/usr/bin/mktemp -d {SCRATCH}) || exit 5\n\
/usr/bin/base64 -D > \"$d/p.plist\" <<'OPEN_PACT_PLIST' || exit 6\n{data}\nOPEN_PACT_PLIST\n\
/usr/bin/pwpolicy setaccountpolicies \"$d/p.plist\" || exit 7\n\
echo CHANGED\n"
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

    #[test]
    fn the_script_runs_only_apple_tools_by_absolute_path() {
        let script = script();
        assert!(script.starts_with("export PATH=/usr/bin:/bin:/usr/sbin:/sbin\nunset TMPDIR\n"));
        for tool in [
            "/bin/mkdir",
            "/bin/rm",
            "/bin/cat",
            "/usr/bin/pwpolicy",
            "/usr/bin/sed",
            "/usr/bin/shasum",
            "/usr/bin/awk",
            "/usr/bin/mktemp",
            "/usr/bin/base64",
        ] {
            assert!(script.contains(tool), "{tool}");
        }
        // Every word that starts a command is a builtin or an absolute path.
        for line in script.lines() {
            let line = line.trim();
            for word in line.split([' ', '(', ';']).filter(|w| w.starts_with('/')) {
                assert!(
                    word.starts_with("/bin/")
                        || word.starts_with("/usr/bin/")
                        || word.starts_with("/usr/sbin/")
                        || word.starts_with("/var/run/")
                        || word.starts_with("/private/var/tmp/")
                        || word.starts_with("/dev/null")
                        || word.starts_with("/sbin"),
                    "{word} in {line}"
                );
            }
        }
        // It never runs a program of this app, and never reads TMPDIR.
        assert!(!script.contains("open-pact-client"));
        assert!(!script.contains("$TMPDIR") && !script.contains("${TMPDIR"));
        assert!(script.contains("/usr/bin/mktemp -d /private/var/tmp/open-pact-pw.XXXXXX"));
        assert!(!script.contains("mktemp -t"));
    }

    #[test]
    fn the_script_compares_the_hash_before_it_writes_and_cleans_up() {
        let script = script();
        let at = |needle: &str| script.find(needle).unwrap_or_else(|| panic!("{needle}"));
        assert!(at("shasum") < at("setaccountpolicies"));
        assert!(at("exit 3") < at("setaccountpolicies"));
        assert!(at("/bin/mkdir \"$lock\"") < at("shasum"));
        assert!(at("POLICY_CHANGED") < at("mktemp"));
        assert!(script.contains(&"ab".repeat(32)));
        assert!(script.contains("trap cleanup EXIT"));
        assert!(script.contains("/bin/rm -rf \"$d\""));
        assert!(script.contains("/bin/rm -rf \"$lock\""));
        assert!(script.contains("ANOTHER_CHANGE_RUNNING"));
        assert_eq!(script.matches("setaccountpolicies").count(), 1);
    }

    #[test]
    fn the_new_policy_is_data_that_no_shell_reads() {
        let plist = b"<plist>it's \"x\" \\ $HOME `id` OPEN_PACT_PLIST</plist>";
        let script = root_script(&"cd".repeat(32), plist).unwrap();
        let encoded = STANDARD.encode(plist);
        let heredoc = format!("<<'OPEN_PACT_PLIST' || exit 6\n{encoded}\nOPEN_PACT_PLIST\n");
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
        assert!(script().contains(&compare_step(READ_POLICY, &"ab".repeat(32))));
        assert!(READ_POLICY.contains("/usr/bin/pwpolicy getaccountpolicies"));
    }

    /// Runs the compare step with sh on a fixture file: no pwpolicy, no root.
    #[cfg(target_os = "macos")]
    fn compare_on(fixture: &std::path::Path, expected: &str) -> (i32, String) {
        let read = format!("/bin/cat '{}'", fixture.display());
        let script = format!("{}echo PROCEED\n", compare_step(&read, expected));
        let output = Command::new("/bin/sh")
            .args(["-c", &script])
            .output()
            .unwrap();
        (
            output.status.code().unwrap(),
            String::from_utf8_lossy(&output.stdout).trim().to_owned(),
        )
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn the_compare_step_proceeds_on_the_same_policy_and_stops_on_another() {
        let dir = tempfile::tempdir().unwrap();
        let fixture = dir.path().join("policy.plist");
        let text = "<?xml version=\"1.0\"?>\n<plist><dict/></plist>\n";
        std::fs::write(&fixture, text).unwrap();
        let same = sha256_hex(text.as_bytes());
        assert_eq!(compare_on(&fixture, &same), (0, "PROCEED".into()));
        // A policy that an administrator changed after the app read it.
        std::fs::write(&fixture, format!("{text}<!-- changed -->\n")).unwrap();
        assert_eq!(compare_on(&fixture, &same), (3, "POLICY_CHANGED".into()));
        // An unreadable policy never matches.
        std::fs::remove_file(&fixture).unwrap();
        assert_eq!(compare_on(&fixture, &same).0, 3);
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
        assert_eq!(parse_pwpolicy_min_length(&text).to_string(), "12");
        let back = pipe(
            PLUTIL,
            &["-convert", "json", "-o", "-", "-"],
            text.as_bytes(),
        )
        .unwrap();
        assert_eq!(
            enforced_min(&serde_json::from_slice(&back).unwrap()),
            Ok(Some(12))
        );
    }
}
