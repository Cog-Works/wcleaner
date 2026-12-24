#![cfg(windows)]

use std::{
    fs,
    panic::{AssertUnwindSafe, catch_unwind},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};
use wcleaner_core::{AccountScope, Approval, CleanupTarget, Module, OperationPlan, ScanIntensity};
use wcleaner_engine::{
    EngineError, ExecutionReport, ItemExecutor, VendorUninstallExecutor, execute_plan,
    execute_vendor_uninstall_stage, reconcile_startup, resume_interrupted_operation,
    resume_vendor_uninstall_operation,
};
use wcleaner_storage::{OperationItemState, StorageError, Store};

#[derive(Default)]
struct ExecutionLog {
    attempts: Vec<String>,
    mutations: Vec<String>,
}

type SharedLog = Arc<Mutex<ExecutionLog>>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ExecutorCrash {
    BeforeMutation(usize),
    AfterMutation(usize),
    ExecutorFailure(usize),
}

struct FixtureExecutor {
    files: [PathBuf; 2],
    names: [String; 2],
    log: SharedLog,
    crash: Option<ExecutorCrash>,
}

impl FixtureExecutor {
    fn target_index(&self, target: &CleanupTarget) -> Result<usize, String> {
        let CleanupTarget::File { path } = target else {
            return Err(format!("unexpected target type: {target:?}"));
        };
        let name = Path::new(path)
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| format!("target has no fixture file name: {path}"))?;
        self.names
            .iter()
            .position(|fixture_name| fixture_name == name)
            .ok_or_else(|| format!("target is outside the fixture: {path}"))
    }

    fn record_attempt(&self, name: &str) {
        self.log.lock().unwrap().attempts.push(name.to_string());
    }

    fn record_mutation(&self, name: &str) {
        self.log.lock().unwrap().mutations.push(name.to_string());
    }
}

impl ItemExecutor for FixtureExecutor {
    fn execute(&mut self, target: &CleanupTarget) -> Result<serde_json::Value, String> {
        let index = self.target_index(target)?;
        let name = self.names[index].clone();
        self.record_attempt(&name);
        if self.crash == Some(ExecutorCrash::ExecutorFailure(index)) {
            return Err("injected executor failure before fixture mutation".into());
        }
        if self.crash == Some(ExecutorCrash::BeforeMutation(index)) {
            panic!("injected crash before fixture mutation");
        }
        let existed = self.files[index].is_file();
        if existed {
            fs::remove_file(&self.files[index]).map_err(|error| error.to_string())?;
            self.record_mutation(&name);
        }
        if self.crash == Some(ExecutorCrash::AfterMutation(index)) {
            panic!("injected crash after fixture mutation");
        }
        Ok(serde_json::json!({
            "path": self.files[index],
            "status": if existed { "removed_fixture" } else { "already_absent" },
        }))
    }
}

struct CrashFixture {
    _temp: tempfile::TempDir,
    database: PathBuf,
    files: [PathBuf; 2],
    names: [String; 2],
    plan: OperationPlan,
    log: SharedLog,
}

impl CrashFixture {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let app = temp.path().join("app");
        fs::create_dir_all(&app).unwrap();
        let files = [app.join("one.fixture"), app.join("two.fixture")];
        fs::write(&files[0], "first synthetic fixture").unwrap();
        fs::write(&files[1], "second synthetic fixture").unwrap();
        let names = files
            .clone()
            .map(|path| path.file_name().unwrap().to_string_lossy().into_owned());
        let targets = files
            .iter()
            .map(|path| CleanupTarget::File {
                path: path.display().to_string(),
            })
            .collect();
        let plan = OperationPlan {
            id: "op-journal-crash-fixture".into(),
            module: Module::DesktopUninstall,
            account_scope: AccountScope::CurrentUser,
            scan_intensity: Some(ScanIntensity::Safe),
            targets,
            requested_by_sid: "S-1-5-fixture-user".into(),
            created_epoch_seconds: 1,
        };
        Self {
            database: temp.path().join("history.db"),
            files,
            names,
            plan,
            log: Arc::default(),
            _temp: temp,
        }
    }

    fn executor(&self, crash: Option<ExecutorCrash>) -> FixtureExecutor {
        FixtureExecutor {
            files: self.files.clone(),
            names: self.names.clone(),
            log: Arc::clone(&self.log),
            crash,
        }
    }
}

fn approval(plan: &OperationPlan) -> Approval {
    Approval {
        operation_id: plan.id.clone(),
        plan_fingerprint: plan.fingerprint(),
        account_scope: plan.account_scope.clone(),
        granted_by_sid: plan.requested_by_sid.clone(),
        expires_epoch_seconds: 10_000,
    }
}

fn run_initial(
    fixture: &CrashFixture,
    crash: Option<ExecutorCrash>,
) -> Result<ExecutionReport, EngineError> {
    let mut store = Store::open(&fixture.database).unwrap();
    let mut executor = fixture.executor(crash);
    execute_plan(
        &mut store,
        &fixture.plan,
        &approval(&fixture.plan),
        &mut executor,
        &mut || false,
        10,
    )
}

fn run_resume(
    fixture: &CrashFixture,
    crash: Option<ExecutorCrash>,
) -> Result<ExecutionReport, EngineError> {
    let mut store = Store::open(&fixture.database).unwrap();
    let mut executor = fixture.executor(crash);
    resume_interrupted_operation(
        &mut store,
        &fixture.plan.id,
        &approval(&fixture.plan),
        &mut executor,
        &mut || false,
        30,
    )
}

fn run_initial_expecting_panic(fixture: &CrashFixture, crash: ExecutorCrash) {
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        let _ = run_initial(fixture, Some(crash));
    }));
    assert!(outcome.is_err(), "executor crash was not injected");
}

fn run_resume_expecting_panic(fixture: &CrashFixture, crash: ExecutorCrash) {
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        let _ = run_resume(fixture, Some(crash));
    }));
    assert!(outcome.is_err(), "executor crash was not injected");
}

fn sql_literal(value: &str) -> String {
    value.replace('\'', "''")
}

fn install_abort_trigger(database: &Path, name: &str, transition: &str, needle: Option<&str>) {
    {
        let _store = Store::open(database).unwrap();
    }
    let mut condition = format!("NEW.transition = '{}'", sql_literal(transition));
    if let Some(needle) = needle {
        condition.push_str(&format!(
            " AND NEW.payload_json LIKE '%{}%'",
            sql_literal(needle)
        ));
    }
    let sql = format!(
        "CREATE TRIGGER {name} BEFORE INSERT ON journal_entries WHEN {condition} BEGIN SELECT RAISE(ABORT, 'injected crash'); END;"
    );
    rusqlite::Connection::open(database)
        .unwrap()
        .execute_batch(&sql)
        .unwrap();
}

fn drop_abort_trigger(database: &Path, name: &str) {
    rusqlite::Connection::open(database)
        .unwrap()
        .execute_batch(&format!("DROP TRIGGER IF EXISTS {name}"))
        .unwrap();
}

fn journal_len(database: &Path, operation_id: &str) -> u64 {
    Store::open(database)
        .unwrap()
        .journal_len(operation_id)
        .unwrap()
}

#[derive(Clone, Copy, Debug)]
enum InitialCrashPoint {
    BeforePlanJournal,
    AfterPlanJournal,
    AfterFirstInProgressBeforeMutation,
    AfterFirstMutationBeforeCheckpoint,
    AfterFirstCompletedCheckpoint,
    AfterSecondInProgressBeforeMutation,
    AfterSecondMutationBeforeCheckpoint,
    AfterSecondCompletedCheckpoint,
    AfterOperationCompletion,
}

fn prepare_initial_crash(point: InitialCrashPoint) -> CrashFixture {
    let fixture = CrashFixture::new();
    match point {
        InitialCrashPoint::BeforePlanJournal => {
            install_abort_trigger(&fixture.database, "abort_plan_journal", "running", None);
            let result = run_initial(&fixture, None);
            drop_abort_trigger(&fixture.database, "abort_plan_journal");
            assert!(result.is_err());
            assert_eq!(journal_len(&fixture.database, &fixture.plan.id), 0);
        }
        InitialCrashPoint::AfterPlanJournal => {
            install_abort_trigger(
                &fixture.database,
                "abort_first_item_start",
                "item:in_progress",
                Some("one.fixture"),
            );
            let result = run_initial(&fixture, None);
            drop_abort_trigger(&fixture.database, "abort_first_item_start");
            assert!(result.is_err());
            assert_eq!(journal_len(&fixture.database, &fixture.plan.id), 1);
        }
        InitialCrashPoint::AfterFirstInProgressBeforeMutation => {
            run_initial_expecting_panic(&fixture, ExecutorCrash::BeforeMutation(0));
            assert_eq!(journal_len(&fixture.database, &fixture.plan.id), 2);
        }
        InitialCrashPoint::AfterFirstMutationBeforeCheckpoint => {
            run_initial_expecting_panic(&fixture, ExecutorCrash::AfterMutation(0));
            assert_eq!(journal_len(&fixture.database, &fixture.plan.id), 2);
        }
        InitialCrashPoint::AfterFirstCompletedCheckpoint => {
            install_abort_trigger(
                &fixture.database,
                "abort_second_item_start",
                "item:in_progress",
                Some("two.fixture"),
            );
            let result = run_initial(&fixture, None);
            drop_abort_trigger(&fixture.database, "abort_second_item_start");
            assert!(result.is_err());
            assert_eq!(journal_len(&fixture.database, &fixture.plan.id), 3);
        }
        InitialCrashPoint::AfterSecondInProgressBeforeMutation => {
            run_initial_expecting_panic(&fixture, ExecutorCrash::BeforeMutation(1));
            assert_eq!(journal_len(&fixture.database, &fixture.plan.id), 4);
        }
        InitialCrashPoint::AfterSecondMutationBeforeCheckpoint => {
            run_initial_expecting_panic(&fixture, ExecutorCrash::AfterMutation(1));
            assert_eq!(journal_len(&fixture.database, &fixture.plan.id), 4);
        }
        InitialCrashPoint::AfterSecondCompletedCheckpoint => {
            install_abort_trigger(
                &fixture.database,
                "abort_operation_completion",
                "completed",
                None,
            );
            let result = run_initial(&fixture, None);
            drop_abort_trigger(&fixture.database, "abort_operation_completion");
            assert!(result.is_err());
            assert_eq!(journal_len(&fixture.database, &fixture.plan.id), 5);
        }
        InitialCrashPoint::AfterOperationCompletion => {
            let report = run_initial(&fixture, None).unwrap();
            assert_eq!(report.completed_items, 2);
            assert_eq!(journal_len(&fixture.database, &fixture.plan.id), 6);
        }
    }
    fixture
}

fn mutation_count(fixture: &CrashFixture, name: &str) -> usize {
    fixture
        .log
        .lock()
        .unwrap()
        .mutations
        .iter()
        .filter(|mutation| mutation.as_str() == name)
        .count()
}

fn attempt_count(fixture: &CrashFixture, name: &str) -> usize {
    fixture
        .log
        .lock()
        .unwrap()
        .attempts
        .iter()
        .filter(|attempt| attempt.as_str() == name)
        .count()
}

fn completed_checkpoint_count(database: &Path, operation_id: &str, name: &str) -> usize {
    Store::open(database)
        .unwrap()
        .operation_journal_entries(operation_id)
        .unwrap()
        .iter()
        .filter(|entry| entry.transition == "item:completed" && entry.payload_json.contains(name))
        .count()
}

fn reconcile(fixture: &CrashFixture, now: u64) {
    let mut store = Store::open(&fixture.database).unwrap();
    reconcile_startup(&mut store, now).unwrap();
}

fn finish_recovery(fixture: &CrashFixture) {
    reconcile(fixture, 40);
    let report = run_resume(fixture, None).unwrap();
    assert_eq!(report.failed_items, 0);
    let store = Store::open(&fixture.database).unwrap();
    assert_eq!(
        store.operation_state(&fixture.plan.id).unwrap().as_deref(),
        Some("completed")
    );
}

fn assert_no_double_effects(fixture: &CrashFixture, expect_recovered: bool) {
    for name in &fixture.names {
        let mutations = mutation_count(fixture, name);
        let expected = usize::from(expect_recovered);
        assert_eq!(mutations, expected, "double mutation for {name}");
        if expect_recovered {
            assert!(!fixture.files.iter().any(|path| {
                path.file_name().and_then(|file_name| file_name.to_str()) == Some(name)
                    && path.exists()
            }));
            assert_eq!(
                completed_checkpoint_count(&fixture.database, &fixture.plan.id, name),
                1,
                "duplicate completed checkpoint for {name}"
            );
        }
    }
}

fn recover_initial_point(point: InitialCrashPoint) {
    let fixture = prepare_initial_crash(point);
    reconcile(&fixture, 20);
    let state = Store::open(&fixture.database)
        .unwrap()
        .operation_state(&fixture.plan.id)
        .unwrap();
    match (point, state.as_deref()) {
        (InitialCrashPoint::BeforePlanJournal, None) => {
            assert_no_double_effects(&fixture, false);
            return;
        }
        (InitialCrashPoint::AfterOperationCompletion, Some("completed")) => {
            assert_no_double_effects(&fixture, true);
            return;
        }
        (_, Some("interrupted")) => {}
        other => panic!("unexpected recovery state: {other:?}"),
    }
    finish_recovery(&fixture);
    assert_no_double_effects(&fixture, true);

    if matches!(
        point,
        InitialCrashPoint::AfterFirstCompletedCheckpoint
            | InitialCrashPoint::AfterSecondInProgressBeforeMutation
            | InitialCrashPoint::AfterSecondMutationBeforeCheckpoint
            | InitialCrashPoint::AfterSecondCompletedCheckpoint
            | InitialCrashPoint::AfterOperationCompletion
    ) {
        assert_eq!(attempt_count(&fixture, "one.fixture"), 1);
    }
    if matches!(
        point,
        InitialCrashPoint::AfterSecondCompletedCheckpoint
            | InitialCrashPoint::AfterOperationCompletion
    ) {
        assert_eq!(attempt_count(&fixture, "two.fixture"), 1);
    }
}

#[test]
fn crash_before_and_after_each_initial_transition_recovers_without_double_mutation() {
    for point in [
        InitialCrashPoint::BeforePlanJournal,
        InitialCrashPoint::AfterPlanJournal,
        InitialCrashPoint::AfterFirstInProgressBeforeMutation,
        InitialCrashPoint::AfterFirstMutationBeforeCheckpoint,
        InitialCrashPoint::AfterFirstCompletedCheckpoint,
        InitialCrashPoint::AfterSecondInProgressBeforeMutation,
        InitialCrashPoint::AfterSecondMutationBeforeCheckpoint,
        InitialCrashPoint::AfterSecondCompletedCheckpoint,
        InitialCrashPoint::AfterOperationCompletion,
    ] {
        recover_initial_point(point);
    }
}

#[test]
fn retried_initial_execution_with_same_stable_operation_id_fails_before_reexecution() {
    let fixture = prepare_initial_crash(InitialCrashPoint::AfterPlanJournal);
    let result = run_initial(&fixture, None);
    assert!(result.is_err());
    assert_eq!(attempt_count(&fixture, "one.fixture"), 0);
    assert_eq!(attempt_count(&fixture, "two.fixture"), 0);

    finish_recovery(&fixture);
    assert_no_double_effects(&fixture, true);
    assert_eq!(attempt_count(&fixture, "one.fixture"), 1);
    assert_eq!(attempt_count(&fixture, "two.fixture"), 1);
}

fn prepare_reconciled_interruption(point: InitialCrashPoint) -> CrashFixture {
    let fixture = prepare_initial_crash(point);
    reconcile(&fixture, 20);
    fixture
}

#[derive(Clone, Copy, Debug)]
enum ReconciliationAbort {
    ItemInterrupted,
    OperationInterrupted,
}

#[test]
fn reconciliation_crash_before_and_after_transitions_is_repeatable() {
    for abort in [
        ReconciliationAbort::ItemInterrupted,
        ReconciliationAbort::OperationInterrupted,
    ] {
        let fixture = prepare_initial_crash(InitialCrashPoint::AfterFirstMutationBeforeCheckpoint);
        let (trigger, transition) = match abort {
            ReconciliationAbort::ItemInterrupted => ("abort_reconcile_item", "item:interrupted"),
            ReconciliationAbort::OperationInterrupted => {
                ("abort_reconcile_operation", "interrupted")
            }
        };
        install_abort_trigger(&fixture.database, trigger, transition, None);
        let outcome = {
            let mut store = Store::open(&fixture.database).unwrap();
            reconcile_startup(&mut store, 21)
        };
        drop_abort_trigger(&fixture.database, trigger);
        assert!(outcome.is_err());
        finish_recovery(&fixture);
        assert_no_double_effects(&fixture, true);
        let interrupted_items = Store::open(&fixture.database)
            .unwrap()
            .operation_journal_entries(&fixture.plan.id)
            .unwrap()
            .iter()
            .filter(|entry| entry.transition == "item:interrupted")
            .count();
        assert_eq!(interrupted_items, 1, "{abort:?}");
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ResumeCrashPoint {
    DuringResumeRunning,
    AfterResumeRunning,
    AfterFirstInProgressBeforeMutation,
    AfterFirstMutationBeforeCheckpoint,
    AfterFirstCompletedCheckpoint,
    AfterSecondInProgressBeforeMutation,
    AfterSecondMutationBeforeCheckpoint,
    AfterSecondCompletedCheckpoint,
    AfterOperationCompletion,
}

fn inject_resume_crash(fixture: &CrashFixture, point: ResumeCrashPoint) {
    match point {
        ResumeCrashPoint::DuringResumeRunning => {
            install_abort_trigger(&fixture.database, "abort_resume_running", "running", None);
            let result = run_resume(fixture, None);
            drop_abort_trigger(&fixture.database, "abort_resume_running");
            assert!(result.is_err());
        }
        ResumeCrashPoint::AfterResumeRunning => {
            install_abort_trigger(
                &fixture.database,
                "abort_resume_first_item_start",
                "item:in_progress",
                Some("one.fixture"),
            );
            let result = run_resume(fixture, None);
            drop_abort_trigger(&fixture.database, "abort_resume_first_item_start");
            assert!(result.is_err());
        }
        ResumeCrashPoint::AfterFirstInProgressBeforeMutation => {
            run_resume_expecting_panic(fixture, ExecutorCrash::BeforeMutation(0));
        }
        ResumeCrashPoint::AfterFirstMutationBeforeCheckpoint => {
            run_resume_expecting_panic(fixture, ExecutorCrash::AfterMutation(0));
        }
        ResumeCrashPoint::AfterFirstCompletedCheckpoint => {
            install_abort_trigger(
                &fixture.database,
                "abort_resume_second_item_start",
                "item:in_progress",
                Some("two.fixture"),
            );
            let result = run_resume(fixture, None);
            drop_abort_trigger(&fixture.database, "abort_resume_second_item_start");
            assert!(result.is_err());
        }
        ResumeCrashPoint::AfterSecondInProgressBeforeMutation => {
            run_resume_expecting_panic(fixture, ExecutorCrash::BeforeMutation(1));
        }
        ResumeCrashPoint::AfterSecondMutationBeforeCheckpoint => {
            run_resume_expecting_panic(fixture, ExecutorCrash::AfterMutation(1));
        }
        ResumeCrashPoint::AfterSecondCompletedCheckpoint => {
            install_abort_trigger(
                &fixture.database,
                "abort_resume_operation_completion",
                "completed",
                None,
            );
            let result = run_resume(fixture, None);
            drop_abort_trigger(&fixture.database, "abort_resume_operation_completion");
            assert!(result.is_err());
        }
        ResumeCrashPoint::AfterOperationCompletion => {
            let report = run_resume(fixture, None).unwrap();
            assert_eq!(report.failed_items, 0);
        }
    }
}

#[test]
fn crash_before_and_after_each_resume_transition_is_repeatable_without_double_mutation() {
    for point in [
        ResumeCrashPoint::DuringResumeRunning,
        ResumeCrashPoint::AfterResumeRunning,
        ResumeCrashPoint::AfterFirstInProgressBeforeMutation,
        ResumeCrashPoint::AfterFirstMutationBeforeCheckpoint,
        ResumeCrashPoint::AfterFirstCompletedCheckpoint,
        ResumeCrashPoint::AfterSecondInProgressBeforeMutation,
        ResumeCrashPoint::AfterSecondMutationBeforeCheckpoint,
        ResumeCrashPoint::AfterSecondCompletedCheckpoint,
        ResumeCrashPoint::AfterOperationCompletion,
    ] {
        let fixture =
            prepare_reconciled_interruption(InitialCrashPoint::AfterFirstInProgressBeforeMutation);
        inject_resume_crash(&fixture, point);
        if point != ResumeCrashPoint::AfterOperationCompletion {
            finish_recovery(&fixture);
        }
        assert_no_double_effects(&fixture, true);
    }
}

#[test]
fn crash_before_failed_item_checkpoint_rolls_back_and_recovery_retries_once() {
    let fixture = CrashFixture::new();
    install_abort_trigger(
        &fixture.database,
        "abort_failed_item_checkpoint",
        "item:failed",
        Some("two.fixture"),
    );
    let result = run_initial(&fixture, Some(ExecutorCrash::ExecutorFailure(1)));
    drop_abort_trigger(&fixture.database, "abort_failed_item_checkpoint");
    assert!(result.is_err());
    assert_eq!(journal_len(&fixture.database, &fixture.plan.id), 4);
    assert_eq!(attempt_count(&fixture, "two.fixture"), 1);
    assert_eq!(mutation_count(&fixture, "two.fixture"), 0);

    finish_recovery(&fixture);
    assert_no_double_effects(&fixture, true);
    assert_eq!(attempt_count(&fixture, "one.fixture"), 1);
    assert_eq!(attempt_count(&fixture, "two.fixture"), 2);
}

#[test]
fn crash_after_failed_item_checkpoint_preserves_failure_without_reexecution() {
    let fixture = CrashFixture::new();
    install_abort_trigger(&fixture.database, "abort_operation_failure", "failed", None);
    let result = run_initial(&fixture, Some(ExecutorCrash::ExecutorFailure(1)));
    drop_abort_trigger(&fixture.database, "abort_operation_failure");
    assert!(result.is_err());
    assert_eq!(journal_len(&fixture.database, &fixture.plan.id), 5);
    assert_eq!(attempt_count(&fixture, "one.fixture"), 1);
    assert_eq!(attempt_count(&fixture, "two.fixture"), 1);

    reconcile(&fixture, 20);
    let report = run_resume(&fixture, None).unwrap();
    assert_eq!(report.completed_items, 0);
    assert_eq!(report.failed_items, 1);
    assert_eq!(attempt_count(&fixture, "one.fixture"), 1);
    assert_eq!(attempt_count(&fixture, "two.fixture"), 1);
    assert_eq!(mutation_count(&fixture, "one.fixture"), 1);
    assert_eq!(mutation_count(&fixture, "two.fixture"), 0);

    let store = Store::open(&fixture.database).unwrap();
    assert_eq!(
        store.operation_state(&fixture.plan.id).unwrap().as_deref(),
        Some("failed")
    );
    let failed_checkpoints = store
        .operation_journal_entries(&fixture.plan.id)
        .unwrap()
        .iter()
        .filter(|entry| {
            entry.transition == "item:failed" && entry.payload_json.contains("two.fixture")
        })
        .count();
    assert_eq!(failed_checkpoints, 1);
}

fn run_initial_cancelling_after_first(
    fixture: &CrashFixture,
) -> Result<ExecutionReport, EngineError> {
    let mut store = Store::open(&fixture.database).unwrap();
    let mut executor = fixture.executor(None);
    let mut checks = 0usize;
    execute_plan(
        &mut store,
        &fixture.plan,
        &approval(&fixture.plan),
        &mut executor,
        &mut || {
            checks += 1;
            checks > 1
        },
        10,
    )
}

#[test]
fn crash_before_cancellation_checkpoint_rolls_back_and_recovery_does_not_repeat_completed_item() {
    let fixture = CrashFixture::new();
    install_abort_trigger(&fixture.database, "abort_cancellation", "cancelled", None);
    let result = run_initial_cancelling_after_first(&fixture);
    drop_abort_trigger(&fixture.database, "abort_cancellation");
    assert!(result.is_err());
    assert_eq!(journal_len(&fixture.database, &fixture.plan.id), 3);
    assert_eq!(mutation_count(&fixture, "one.fixture"), 1);
    assert_eq!(mutation_count(&fixture, "two.fixture"), 0);

    finish_recovery(&fixture);
    assert_no_double_effects(&fixture, true);
    assert_eq!(attempt_count(&fixture, "one.fixture"), 1);
    assert_eq!(attempt_count(&fixture, "two.fixture"), 1);
}

#[test]
fn committed_cancellation_survives_restart_without_resuming() {
    let fixture = CrashFixture::new();
    let report = run_initial_cancelling_after_first(&fixture).unwrap();
    assert!(report.cancelled);
    assert_eq!(journal_len(&fixture.database, &fixture.plan.id), 4);
    assert!(!fixture.files[0].exists());
    assert!(fixture.files[1].exists());

    reconcile(&fixture, 20);
    assert_eq!(
        Store::open(&fixture.database)
            .unwrap()
            .operation_state(&fixture.plan.id)
            .unwrap()
            .as_deref(),
        Some("cancelled")
    );
    assert!(matches!(
        run_resume(&fixture, None),
        Err(EngineError::InvalidResumeState(_))
    ));
    assert_eq!(attempt_count(&fixture, "one.fixture"), 1);
    assert_eq!(attempt_count(&fixture, "two.fixture"), 0);
    assert!(fixture.files[1].exists());
}

struct RebootVendorExecutor {
    calls: SharedLog,
}

impl VendorUninstallExecutor for RebootVendorExecutor {
    fn run_vendor_uninstaller(&mut self, stable_id: &str) -> Result<serde_json::Value, String> {
        self.log_calls(stable_id);
        if stable_id == "first-fixture" {
            Ok(
                serde_json::json!({"result":{"vendor_uninstallers":[{"outcome":"reboot_required","success":true}]}}),
            )
        } else {
            Ok(
                serde_json::json!({"result":{"vendor_uninstallers":[{"outcome":"completed","success":true}]}}),
            )
        }
    }
}

impl RebootVendorExecutor {
    fn log_calls(&self, stable_id: &str) {
        self.calls
            .lock()
            .unwrap()
            .attempts
            .push(stable_id.to_string());
    }
}

fn vendor_restart_plan() -> OperationPlan {
    OperationPlan {
        id: "op-vendor-uninstall-reboot-crash-fixture".into(),
        module: Module::DesktopUninstall,
        account_scope: AccountScope::CurrentUser,
        scan_intensity: Some(ScanIntensity::Safe),
        targets: vec![
            CleanupTarget::InstallEntry {
                stable_id: "first-fixture".into(),
                expected_identity_sha256: "first-identity".into(),
                approved_unsigned_sha256: None,
            },
            CleanupTarget::InstallEntry {
                stable_id: "second-fixture".into(),
                expected_identity_sha256: "second-identity".into(),
                approved_unsigned_sha256: None,
            },
        ],
        requested_by_sid: "S-1-5-fixture-user".into(),
        created_epoch_seconds: 1,
    }
}

fn vendor_call_log(log: &SharedLog) -> Vec<String> {
    log.lock().unwrap().attempts.clone()
}

#[test]
fn crash_after_reboot_checkpoint_before_pending_restart_state_still_requires_restart() {
    let temp = tempfile::tempdir().unwrap();
    let database = temp.path().join("history.db");
    let plan = vendor_restart_plan();
    let calls = SharedLog::default();
    install_abort_trigger(&database, "abort_pending_restart", "pending_restart", None);
    let initial = {
        let mut store = Store::open(&database).unwrap();
        let mut executor = RebootVendorExecutor {
            calls: Arc::clone(&calls),
        };
        execute_vendor_uninstall_stage(
            &mut store,
            &plan,
            &approval(&plan),
            &mut executor,
            &mut || false,
            10,
        )
    };
    drop_abort_trigger(&database, "abort_pending_restart");
    assert!(initial.is_err());
    assert_eq!(vendor_call_log(&calls), vec!["first-fixture"]);
    assert_eq!(journal_len(&database, &plan.id), 3);
    assert_eq!(
        Store::open(&database)
            .unwrap()
            .operation_state(&plan.id)
            .unwrap()
            .as_deref(),
        Some("running")
    );

    {
        let mut store = Store::open(&database).unwrap();
        reconcile_startup(&mut store, 20).unwrap();
    }
    let before_reboot = {
        let mut store = Store::open(&database).unwrap();
        let mut executor = RebootVendorExecutor {
            calls: Arc::clone(&calls),
        };
        resume_vendor_uninstall_operation(
            &mut store,
            &plan.id,
            &approval(&plan),
            &mut executor,
            &mut || false,
            30,
        )
    };
    assert!(matches!(
        before_reboot,
        Err(EngineError::InvalidResumeState(_))
    ));
    assert_eq!(vendor_call_log(&calls), vec!["first-fixture"]);

    {
        let mut store = Store::open(&database).unwrap();
        let first_item = store
            .all_operation_items(&plan.id)
            .unwrap()
            .into_iter()
            .find(|item| item.target_json.contains("first-fixture"))
            .unwrap();
        let mut payload: serde_json::Value =
            serde_json::from_str(&first_item.payload_json).unwrap();
        payload["result"]["boot_time_epoch_seconds"] = serde_json::json!(0);
        store
            .record_item_checkpoint(
                &plan.id,
                &plan.targets[0],
                OperationItemState::Completed,
                &payload,
                31,
            )
            .unwrap();
    }
    let resumed = {
        let mut store = Store::open(&database).unwrap();
        let mut executor = RebootVendorExecutor {
            calls: Arc::clone(&calls),
        };
        resume_vendor_uninstall_operation(
            &mut store,
            &plan.id,
            &approval(&plan),
            &mut executor,
            &mut || false,
            40,
        )
        .unwrap()
    };
    assert_eq!(resumed.completed_items, 1);
    assert_eq!(resumed.failed_items, 0);
    assert_eq!(
        vendor_call_log(&calls),
        vec!["first-fixture", "second-fixture"]
    );
    assert_eq!(
        Store::open(&database)
            .unwrap()
            .operation_state(&plan.id)
            .unwrap()
            .as_deref(),
        Some("completed")
    );
}

struct LockCheckingExecutor {
    database: PathBuf,
}

impl ItemExecutor for LockCheckingExecutor {
    fn execute(&mut self, _target: &CleanupTarget) -> Result<serde_json::Value, String> {
        let mut second_store = Store::open(&self.database).map_err(|error| error.to_string())?;
        let error = reconcile_startup(&mut second_store, 90).unwrap_err();
        if matches!(error, StorageError::CleanupLock(_)) {
            Ok(serde_json::json!({"lock_excluded_reconciliation": true}))
        } else {
            Err(format!("startup reconciliation was not excluded: {error}"))
        }
    }
}

#[test]
fn execution_excludes_concurrent_startup_reconciliation() {
    let fixture = CrashFixture::new();
    let mut store = Store::open(&fixture.database).unwrap();
    let mut executor = LockCheckingExecutor {
        database: fixture.database.clone(),
    };
    let report = execute_plan(
        &mut store,
        &fixture.plan,
        &approval(&fixture.plan),
        &mut executor,
        &mut || false,
        10,
    )
    .unwrap();
    assert_eq!(report.completed_items, 2);
    drop(store);
    let mut store = Store::open(&fixture.database).unwrap();
    reconcile_startup(&mut store, 91).unwrap();
}
