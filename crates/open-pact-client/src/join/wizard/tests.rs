use super::*;

#[test]
fn review_stop_message_names_step_six() {
    assert_eq!(
        stopped_message(6, "open-pact-client join"),
        "Stopped at [6/6]. Continue with: open-pact-client join"
    );
}
