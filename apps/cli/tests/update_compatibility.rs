#![cfg(windows)]

use std::process::Command;

fn cli_output(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_wcleaner-cli"))
        .args(args)
        .output()
        .unwrap()
}

fn stderr_json(output: &std::process::Output) -> serde_json::Value {
    serde_json::from_slice(&output.stderr).unwrap()
}

#[test]
fn revo_update_silent_is_recognized_but_fails_closed_without_mutation() {
    let output = cli_output(&["/update", "/silent"]);
    assert_eq!(output.status.code(), Some(5));
    assert!(
        output.stdout.is_empty(),
        "fail-closed update emitted partial stdout"
    );
    let error = stderr_json(&output);
    assert_eq!(error["error"]["class"].as_str(), Some("blocked_by_state"));
    assert!(
        error["error"]["message"].as_str().is_some_and(
            |message| message.contains("silent unattended self-update is not implemented")
        ),
        "unexpected update error: {error}"
    );

    for args in [
        vec!["/update"],
        vec!["/update", "/silent", "unexpected"],
        vec!["/update", "/interactive"],
    ] {
        let output = cli_output(&args);
        assert_eq!(output.status.code(), Some(2), "args {args:?}");
        let error = stderr_json(&output);
        assert_eq!(error["error"]["class"].as_str(), Some("syntax_error"));
    }
}
