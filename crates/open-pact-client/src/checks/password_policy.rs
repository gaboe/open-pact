//! Raises the global minimum password length of this Mac. The whole read-modify-write runs in one
//! process as root (the desktop app starts it through the administrator prompt of macOS), so no
//! file that a user can write and no stale copy of the policy is ever involved: the policy is read,
//! edited and applied from a directory that only root can enter, and read back to prove the result.
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::{Map, Value, json};

use super::macos_v3::parse_pwpolicy_min_length;

const PWPOLICY: &str = "/usr/bin/pwpolicy";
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

/// The process must be root: it replaces the account policy of the whole computer.
pub fn require_root(euid: u32) -> Result<(), String> {
    if euid == 0 {
        Ok(())
    } else {
        Err("This step changes the account policy of the computer and runs only as an administrator (root).".into())
    }
}

#[cfg(unix)]
fn effective_uid() -> u32 {
    // SAFETY: geteuid has no arguments and cannot fail.
    unsafe { libc::geteuid() }
}

#[cfg(not(unix))]
fn effective_uid() -> u32 {
    u32::MAX
}

/// A new directory that only its owner can enter. It is removed with everything in it when the
/// guard drops, on every path.
struct PrivateDir(PathBuf);

impl PrivateDir {
    fn new() -> Result<Self, String> {
        let path = std::env::temp_dir().join(format!("open-pact-{}", uuid::Uuid::new_v4()));
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder
            .create(&path)
            .map_err(|error| format!("A private folder could not be made: {error}"))?;
        Ok(Self(path))
    }

    fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for PrivateDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run(program: &str, args: &[&Path]) -> Result<String, String> {
    let output = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|error| format!("{program}: {error}"))?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        Err(format!(
            "{program} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

fn account_policies() -> Result<String, String> {
    run(PWPOLICY, &[Path::new("getaccountpolicies")])
}

fn already(min: i32) -> String {
    format!("The minimum password length is already at least {min}.")
}

/// Raises the minimum password length of this Mac to min as root, and proves it by reading the
/// policy back. It never reads or writes the client home.
pub fn raise_min_length(min: i32) -> Result<String, String> {
    require_root(effective_uid())?;
    if !(1..=MAX_MIN_LENGTH).contains(&min) {
        return Err(format!("A minimum length of {min} is not valid."));
    }
    let before = account_policies()?;
    match parse_pwpolicy_min_length(&before).to_string().as_str() {
        "unknown" => {
            return Err(
                "The account policy is in a shape that this app does not read, so it is not changed."
                    .into(),
            );
        }
        shown if shown.parse::<i32>().is_ok_and(|current| current >= min) => {
            return Ok(already(min));
        }
        _ => {}
    }
    let start = before
        .find("<?xml")
        .or_else(|| before.find("<plist"))
        .ok_or("The account policy is not a property list.")?;
    let dir = PrivateDir::new()?;
    let (current, as_json, edited, new) = (
        dir.file("current.plist"),
        dir.file("current.json"),
        dir.file("new.json"),
        dir.file("new.plist"),
    );
    fs::write(&current, &before[start..]).map_err(|error| error.to_string())?;
    run(
        PLUTIL,
        &[
            Path::new("-convert"),
            Path::new("json"),
            Path::new("-o"),
            &as_json,
            &current,
        ],
    )?;
    let converted = fs::read_to_string(&as_json).map_err(|error| error.to_string())?;
    let value: Value = serde_json::from_str(&converted)
        .map_err(|error| format!("The account policy is not readable: {error}"))?;
    let value = match raise_min_length_json(value, min)? {
        Edit::Unchanged(_) => return Ok(already(min)),
        Edit::Changed(value) => value,
    };
    fs::write(&edited, value.to_string()).map_err(|error| error.to_string())?;
    run(
        PLUTIL,
        &[
            Path::new("-convert"),
            Path::new("xml1"),
            Path::new("-o"),
            &new,
            &edited,
        ],
    )?;
    run(PWPOLICY, &[Path::new("setaccountpolicies"), &new])?;
    let after = parse_pwpolicy_min_length(&account_policies()?).to_string();
    if after.parse::<i32>().is_ok_and(|now| now >= min) {
        Ok(format!("The minimum password length is now {after}."))
    } else {
        Err(format!(
            "The policy was written, but it reads as {after}, not {min} or more."
        ))
    }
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

    #[test]
    fn only_root_may_run_the_step() {
        assert!(require_root(0).is_ok());
        assert!(require_root(501).is_err());
        assert!(require_root(u32::MAX).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn the_private_directory_is_closed_to_others_and_removed_on_drop() {
        use std::os::unix::fs::PermissionsExt;
        let dir = PrivateDir::new().unwrap();
        let path = dir.0.clone();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o700
        );
        fs::write(dir.file("a"), "x").unwrap();
        drop(dir);
        assert!(!path.exists());
    }

    /// The edited policy converts to a plist that the check of the app reads as the new minimum.
    #[cfg(target_os = "macos")]
    #[test]
    fn the_edited_policy_reads_back_as_the_new_minimum_through_plutil() {
        let dir = PrivateDir::new().unwrap();
        let (json_path, plist_path) = (dir.file("p.json"), dir.file("p.plist"));
        fs::write(&json_path, changed(default_policy(), 12).to_string()).unwrap();
        run(
            PLUTIL,
            &[
                Path::new("-convert"),
                Path::new("xml1"),
                Path::new("-o"),
                &plist_path,
                &json_path,
            ],
        )
        .unwrap();
        let text = fs::read_to_string(&plist_path).unwrap();
        assert_eq!(parse_pwpolicy_min_length(&text).to_string(), "12");
    }
}
