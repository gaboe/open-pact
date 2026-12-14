use super::*;
use crate::locallog;

/// The list that step 5 would show now, as an app shows it: its lines and what it is bound to.
#[test]
fn log_show_prints_a_send_with_an_unverified_twin_once() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("claims.jsonl");
    locallog::append(
        &path,
        br#"{"fictional":"send"}"#,
        br#"{"status":"accepted"}"#,
    )
    .unwrap();
    let mut twin = locallog::read(&path).unwrap().remove(0);
    twin.unverified = true;
    locallog::append_record(&path, &twin).unwrap();

    let text = log_show_text(&path).unwrap();

    assert_eq!(text.matches("== ").count(), 1, "{text}");
}
