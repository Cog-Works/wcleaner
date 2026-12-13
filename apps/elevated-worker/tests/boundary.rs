use std::io::Write;
use std::process::{Command, Stdio};
use wcleaner_core::{
    AccountScope, Approval, CleanupTarget, Module, OperationPlan, PrivilegedOperation,
    PrivilegedRequest, ScanIntensity::Safe,
};

fn valid_request() -> PrivilegedRequest {
    let plan = OperationPlan {
        id: "op-1".into(),
        module: Module::DesktopUninstall,
        account_scope: AccountScope::Machine,
        scan_intensity: Some(Safe),
        targets: vec![CleanupTarget::File {
            path: r"C:\Program Files\Fixture\app.exe".into(),
        }],
        requested_by_sid: "S-1-5-user".into(),
        created_epoch_seconds: 10,
    };
    PrivilegedRequest {
        approval: Approval {
            operation_id: plan.id.clone(),
            plan_fingerprint: plan.fingerprint(),
            account_scope: plan.account_scope.clone(),
            granted_by_sid: plan.requested_by_sid.clone(),
            expires_epoch_seconds: 100,
        },
        operation: PrivilegedOperation::DeleteApprovedTargets {
            operation_id: plan.id.clone(),
        },
        executing_user_sid: plan.requested_by_sid.clone(),
        now_epoch_seconds: 20,
        plan,
    }
}

fn worker_output(input: &str) -> String {
    let mut child = Command::new(env!("CARGO_BIN_EXE_wcleaner-elevated-worker"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn worker_rejects_shell_command_shapes() {
    let output = worker_output(r#"{"operation":"shell","command":"cmd.exe /c whoami"}"#);
    assert!(output.contains(r#""status":"rejected""#), "{output}");
}

#[test]
fn worker_rejects_wrong_user_requests() {
    let mut request = valid_request();
    request.executing_user_sid = "S-1-5-other-user".into();
    let input = serde_json::to_string(&request).unwrap() + "\n";
    let output = worker_output(&input);
    assert!(output.contains(r#""status":"rejected""#), "{output}");
}

#[test]
fn worker_validates_typed_request_shape() {
    let input = serde_json::to_string(&valid_request()).unwrap() + "\n";
    let output = worker_output(&input);
    assert!(output.contains(r#""status":"unsupported""#), "{output}");
    assert!(!output.contains("rejected"), "{output}");
}
