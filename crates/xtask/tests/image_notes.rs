#![cfg(unix)]

#[path = "common/argv_stub.rs"]
mod argv_stub;

use argv_stub::Stubs;
use std::fs;
use std::process::{Command, Output};
use tempfile::TempDir;

const DRAFT_TAG: &str = "untagged-1391b6e7ae9f972f6de0";

/// A stub gh over a release kept in plain files: what the real gh and its jq filters answer.
const MOCK_GH: &str = r#"
s=$MOCK_DIR
get() { cat "$s/$1" 2>/dev/null; }
set_() { printf '%s' "$2" > "$s/$1"; }
flag() { name=$1; shift; while [ $# -gt 1 ]; do if [ "$1" = "$name" ]; then printf '%s' "$2"; return; fi; shift; done; }
if [ "$1" = release ] && [ "$2" = view ]; then
  v=$(( $(get views) + 1 )); set_ views "$v"
  pa=$(get publish_after)
  if [ -n "$pa" ] && [ "$v" -gt "$pa" ]; then set_ draft false; set_ tag_name "$TAG"; fi
  [ "$(get exists)" = true ] || exit 1
  if [ -n "$(flag --json "$@")" ] && [ "$(get draft)" = false ] && [ "$(get tag_name)" = "$TAG" ]; then
    printf '{"isDraft":false,"tagName":"%s"}\n' "$TAG"
  fi
  exit 0
fi
if [ "$1" = release ] && [ "$2" = edit ]; then
  set_ body "$(flag --notes "$@")"
  exit 0
fi
if [ "$1" = api ]; then
  path=; for a in "$@"; do case "$a" in repos/*) path=$a; break ;; esac; done
  case "$path" in
    repos/*/*/releases/tags/*)
      [ "$(get exists)" = true ] && [ "$(get draft)" = false ] || exit 1
      get id; echo; exit 0 ;;
    repos/*/*/releases/*)
      [ "$(get exists)" = true ] && [ "${path##*/}" = "$(get id)" ] || exit 1
      if [ "$(flag -X "$@")" = PATCH ]; then
        names=; val=; prev=
        for a in "$@"; do
          if [ "$prev" = -f ]; then names="$names ${a%%=*}"; val=${a#*=}; fi
          prev=$a
        done
        [ "$names" = " body" ] || exit 92
        set_ body "$val"
        if [ -n "$(get after_edit_tag)" ]; then set_ tag_name "$(get after_edit_tag)"; fi
        exit 0
      fi
      if [ -n "$(get tag_on_read)" ]; then set_ tag_name "$(get tag_on_read)"; fi
      case "$(flag --jq "$@")" in
        *.body*) printf '%s %s\n%s\n' "$(get tag_name)" "$(get draft)" "$(get body)" ;;
        *) printf '%s %s\n' "$(get tag_name)" "$(get draft)" ;;
      esac
      exit 0 ;;
  esac
fi
exit 99
"#;

struct Release {
    exists: bool,
    draft: bool,
    tag_name: String,
    body: String,
    publish_after: Option<u32>,
    after_edit_tag: Option<String>,
    tag_on_read: Option<String>,
}

fn release() -> Release {
    Release {
        exists: true,
        draft: false,
        tag_name: "v1.2.3".into(),
        body: String::new(),
        publish_after: None,
        after_edit_tag: None,
        tag_on_read: None,
    }
}

/// The release as the stub holds it after the run.
struct State {
    body: String,
    tag_name: String,
    draft: bool,
}

fn run_script(release: Release, attempts: &str) -> (Output, Vec<Vec<String>>, State) {
    let stubs = Stubs::new();
    stubs.add("gh", MOCK_GH);
    let mock = TempDir::new().unwrap();
    let put = |name: &str, text: &str| fs::write(mock.path().join(name), text).unwrap();
    put("exists", &release.exists.to_string());
    put("draft", &release.draft.to_string());
    put("tag_name", &release.tag_name);
    put("body", &release.body);
    put("id", "42");
    put("views", "0");
    put(
        "publish_after",
        &release
            .publish_after
            .map(|n| n.to_string())
            .unwrap_or_default(),
    );
    put(
        "after_edit_tag",
        &release.after_edit_tag.unwrap_or_default(),
    );
    put("tag_on_read", &release.tag_on_read.unwrap_or_default());
    let result = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .arg("image-notes")
        .env_clear()
        .env("PATH", stubs.path_env())
        .env("MOCK_DIR", mock.path())
        .env("GH_REPO", "example/open-pact")
        .env("TAG", "v1.2.3")
        .env("GATEWAY_IMAGE", "example/gateway")
        .env("WITNESS_IMAGE", "example/witness")
        .env("GATEWAY_DIGEST", format!("sha256:{}", "a".repeat(64)))
        .env("WITNESS_DIGEST", format!("sha256:{}", "b".repeat(64)))
        .env("WAIT_ATTEMPTS", attempts)
        .env("WAIT_SECONDS", "0")
        .output()
        .unwrap();
    let read = |name: &str| fs::read_to_string(mock.path().join(name)).unwrap();
    let state = State {
        body: read("body"),
        tag_name: read("tag_name"),
        draft: read("draft") == "true",
    };
    (result, stubs.calls("gh"), state)
}

fn stderr(result: &Output) -> String {
    String::from_utf8_lossy(&result.stderr).into_owned()
}

fn views(calls: &[Vec<String>]) -> usize {
    calls
        .iter()
        .filter(|c| c[..2] == ["release", "view"])
        .count()
}

fn patches(calls: &[Vec<String>]) -> Vec<&Vec<String>> {
    calls
        .iter()
        .filter(|c| c[0] == "api" && c.iter().any(|a| a == "PATCH"))
        .collect()
}

fn edits(calls: &[Vec<String>]) -> usize {
    calls
        .iter()
        .filter(|c| c[..2] == ["release", "edit"])
        .count()
}

fn digests() -> String {
    format!("example/gateway@sha256:{}", "a".repeat(64))
}

#[test]
fn test_a_draft_is_not_edited_and_the_wait_keeps_waiting() {
    let (result, calls, state) = run_script(
        Release {
            draft: true,
            tag_name: DRAFT_TAG.into(),
            ..release()
        },
        "3",
    );
    assert!(!result.status.success());
    assert!(stderr(&result).contains("client-release.yml"));
    assert_eq!(views(&calls), 3);
    assert!(patches(&calls).is_empty());
    assert_eq!(edits(&calls), 0);
    assert_eq!(state.body, "");
}

#[test]
fn test_it_waits_for_the_publish_then_changes_only_the_body() {
    let (result, calls, state) = run_script(
        Release {
            draft: true,
            tag_name: DRAFT_TAG.into(),
            publish_after: Some(2),
            ..release()
        },
        "5",
    );
    assert!(result.status.success(), "{}", stderr(&result));
    assert!(state.body.contains(&digests()));
    assert!(
        state
            .body
            .contains("scripts/verify-release.sh --target witness v1.2.3")
    );
    assert_eq!(state.tag_name, "v1.2.3");
    assert!(!state.draft);
    assert_eq!(edits(&calls), 0);
    let patches = patches(&calls);
    assert_eq!(patches.len(), 1);
    assert_eq!(patches[0].len(), 6);
    assert_eq!(patches[0][4], "-f");
    assert!(patches[0][5].starts_with("body="), "{}", patches[0][5]);
}

#[test]
fn test_a_published_release_gets_only_the_body_changed() {
    let (result, calls, state) = run_script(
        Release {
            body: "Existing note.".into(),
            ..release()
        },
        "3",
    );
    assert!(result.status.success(), "{}", stderr(&result));
    assert!(
        state.body.starts_with("Existing note.\n\nImage digests"),
        "{}",
        state.body
    );
    assert_eq!(state.tag_name, "v1.2.3");
    assert!(!state.draft);
    assert_eq!(edits(&calls), 0);
    let patches = patches(&calls);
    assert_eq!(patches.len(), 1);
    assert_eq!(patches[0][4], "-f");
    assert!(patches[0][5].starts_with("body="), "{}", patches[0][5]);
}

#[test]
fn test_a_second_run_does_not_repeat_the_digests() {
    let (_, _, first) = run_script(release(), "3");
    let (result, calls, state) = run_script(
        Release {
            body: first.body.clone(),
            ..release()
        },
        "3",
    );
    assert!(result.status.success(), "{}", stderr(&result));
    assert_eq!(state.body, first.body);
    assert!(patches(&calls).is_empty());
}

#[test]
fn test_it_fails_when_the_tag_moves_after_the_edit() {
    let (result, _, _) = run_script(
        Release {
            after_edit_tag: Some(DRAFT_TAG.into()),
            ..release()
        },
        "3",
    );
    assert!(!result.status.success());
    assert!(stderr(&result).contains("::error::"));
}

#[test]
fn test_it_fails_clearly_and_changes_nothing_when_no_release_appears() {
    let (result, calls, _) = run_script(
        Release {
            exists: false,
            ..release()
        },
        "4",
    );
    assert!(!result.status.success());
    assert!(stderr(&result).contains("client-release.yml"));
    assert_eq!(views(&calls), 4);
    assert!(patches(&calls).is_empty());
    assert_eq!(edits(&calls), 0);
}

#[test]
fn test_a_draft_that_carries_the_planned_tag_is_not_edited() {
    let (result, calls, state) = run_script(
        Release {
            draft: true,
            tag_name: "v1.2.3".into(),
            ..release()
        },
        "3",
    );
    assert!(!result.status.success());
    assert!(stderr(&result).contains("client-release.yml"));
    assert_eq!(views(&calls), 3);
    assert!(patches(&calls).is_empty());
    assert_eq!(state.body, "");
}

#[test]
fn test_a_tag_that_moves_after_the_lookup_changes_nothing() {
    let both = format!(
        "Image digests\n- gateway: `{}`\n- witness: `example/witness@sha256:{}`",
        digests(),
        "b".repeat(64)
    );
    let (result, calls, state) = run_script(
        Release {
            body: both.clone(),
            tag_on_read: Some("v1.2.4".into()),
            ..release()
        },
        "3",
    );
    assert!(!result.status.success());
    assert!(stderr(&result).contains("::error::"));
    assert!(patches(&calls).is_empty());
    assert_eq!(state.body, both);
}

#[test]
fn test_a_long_release_body_gets_the_digests_on_every_run() {
    // The pipe bug showed only on some runs, so each run repeats the same long body.
    for _ in 0..5 {
        let (result, calls, state) = run_script(
            Release {
                body: "a".repeat(120000),
                ..release()
            },
            "3",
        );
        assert!(result.status.success(), "{}", stderr(&result));
        assert!(state.body.contains(&digests()));
        assert_eq!(patches(&calls).len(), 1);
    }
}
