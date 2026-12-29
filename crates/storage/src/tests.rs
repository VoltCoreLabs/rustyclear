use std::{fs, num::NonZeroU32};

use rustyclear_domain::{
    ActualChange, Application, ApplicationId, ApplicationScope, Architecture, IdentityKey,
    InstallationSource, InstallationType, KnownChange, OperationHeader, OperationId,
    OperationStatus, Plan, PlanAction, PlanId, PlanMode, PlanRevision, PlanStep, PlanTarget,
    Protection, RegistryHive, RegistryView, SignatureStatus, StepDisposition, StepIntent, StepKey,
    StepOutcome, ThemePreference, TimestampMs, WindowsText,
};

use crate::{
    StorageError, Store,
    profile::{Profile, qa_target},
    schema,
};

fn fixture() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("qa-rustyclear-")
        .tempdir_in(qa_target().expect("qualified local target"))
        .expect("isolated fixture")
}

fn store(fixture: &tempfile::TempDir) -> Result<Store, StorageError> {
    Store::open_profile(Profile::open_fixture(fixture.path())?)
}

fn time(value: i64) -> TimestampMs {
    TimestampMs::new(value).expect("fixture timestamp")
}

fn application() -> Application {
    Application {
        id: ApplicationId::new(),
        identity: IdentityKey::Arp {
            hive: RegistryHive::Machine,
            view: RegistryView::View64,
            key: WindowsText::new("fixture".encode_utf16().collect()).expect("key"),
        },
        name: "Fixture only".into(),
        version: None,
        publisher: None,
        architecture: Architecture::X64,
        installation_type: InstallationType::Win32,
        installation_source: InstallationSource::Arp,
        scope: ApplicationScope::Machine,
        install_location: None,
        executable: None,
        signature: SignatureStatus::Unknown,
        estimated_size: None,
        installation_date: None,
        observed_at: time(1),
        protection: Protection::Unknown,
        claims: vec![],
        dependencies: vec![],
    }
}

fn plan(application_id: ApplicationId) -> Plan {
    Plan::new(
        PlanId::new(),
        PlanRevision::new(1).expect("revision"),
        application_id,
        ApplicationScope::Machine,
        PlanMode::DryRun,
        time(1),
        time(100),
        vec![PlanStep {
            index: 0,
            action: PlanAction::Review,
            target: PlanTarget::Application(application_id),
            preconditions: vec![],
        }],
    )
    .expect("plan")
}

#[test]
fn bootstrap_reopen_and_theme_persistence() {
    let dir = fixture();
    let interrupted = dir
        .path()
        .join(format!("state.sqlite3.init-{}", uuid::Uuid::new_v4()));
    fs::write(&interrupted, b"interrupted staging fixture").expect("fixture only");
    let mut db = store(&dir).expect("bootstrap");
    let snapshot = db.snapshot().expect("empty snapshot");
    assert_eq!(snapshot.schema_version, schema::SCHEMA_VERSION);
    assert_eq!(snapshot.theme, ThemePreference::System);
    assert!(snapshot.history.is_empty());
    assert_eq!(snapshot.unresolved_steps, 0);
    db.save_theme(ThemePreference::Dark).expect("save");
    drop(db);
    let db = store(&dir).expect("reopen");
    assert_eq!(db.load_theme().expect("load"), ThemePreference::Dark);
    assert_eq!(
        fs::read(interrupted).expect("untouched"),
        b"interrupted staging fixture"
    );
}

#[test]
fn refuses_foreign_newer_and_unbranded_canonical_without_modifying_bytes() {
    let mut header = vec![0; 100];
    header[..16].copy_from_slice(b"SQLite format 3\0");
    header[18..20].copy_from_slice(&[1, 1]);
    header[60..64].copy_from_slice(&(schema::SCHEMA_VERSION + 1).to_be_bytes());
    header[68..72].copy_from_slice(&schema::APPLICATION_ID.to_be_bytes());
    for bytes in [vec![], b"not our DB".to_vec(), header] {
        let dir = fixture();
        let path = dir.path().join("state.sqlite3");
        fs::write(&path, &bytes).expect("fixture only");
        assert!(store(&dir).is_err());
        assert_eq!(fs::read(path).expect("untouched"), bytes);
        assert_eq!(fs::read_dir(dir.path()).expect("fixture list").count(), 1);
    }
}

#[test]
fn rejects_linked_database_without_touching_target() {
    let dir = fixture();
    let target = dir.path().join("fixture-object");
    fs::write(&target, b"fixture only").expect("fixture");
    fs::hard_link(&target, dir.path().join("state.sqlite3")).expect("same-volume fixture link");
    assert!(matches!(store(&dir), Err(StorageError::UnsafePath(_))));
    assert_eq!(fs::read(target).expect("untouched"), b"fixture only");
}

#[test]
fn immutable_plan_and_durable_journal_reopen_without_replay() {
    let dir = fixture();
    let mut db = store(&dir).expect("bootstrap");
    let app = application();
    db.put_application(&app).expect("application");
    assert_eq!(
        db.application_id_for_identity(&app.identity)
            .expect("identity"),
        Some(app.id)
    );
    assert_eq!(
        db.load_application(app.id).expect("application"),
        Some(app.clone())
    );
    let mut collision = app.clone();
    collision.id = ApplicationId::new();
    assert!(db.put_application(&collision).is_err());

    let plan = plan(app.id);
    db.insert_plan(&plan).expect("plan");
    assert!(db.insert_plan(&plan).is_err());
    collision.identity = IdentityKey::Arp {
        hive: RegistryHive::Machine,
        view: RegistryView::View64,
        key: WindowsText::new("other fixture".encode_utf16().collect()).expect("key"),
    };
    db.put_application(&collision).expect("separate identity");
    let wrong_owner = Plan::new(
        plan.id(),
        PlanRevision::new(2).expect("revision"),
        collision.id,
        ApplicationScope::Machine,
        PlanMode::DryRun,
        time(1),
        time(100),
        vec![PlanStep {
            index: 0,
            action: PlanAction::Review,
            target: PlanTarget::Application(collision.id),
            preconditions: vec![],
        }],
    )
    .expect("different owner plan");
    assert!(db.insert_plan(&wrong_owner).is_err());
    let operation = OperationHeader::new(OperationId::new(), &plan, time(2)).expect("operation");
    let id = operation.id();
    db.begin_operation(&operation).expect("start");
    assert!(db.begin_operation(&operation).is_err());
    db.transition_operation(id, OperationStatus::Preparing, time(3))
        .expect("prepare");

    let key = StepKey {
        operation_id: id,
        step_index: 0,
        attempt: NonZeroU32::MIN,
    };
    let intent = StepIntent {
        key,
        recorded_at: time(4),
    };
    assert!(
        db.record_intent(&StepIntent {
            key: StepKey {
                step_index: 1,
                ..key
            },
            ..intent.clone()
        })
        .is_err()
    );
    db.record_intent(&intent).expect("intent");
    assert!(db.record_intent(&intent).is_err());
    assert!(
        db.transition_operation(id, OperationStatus::AwaitingConfirmation, time(5))
            .is_err()
    );

    drop(db);
    let mut db = store(&dir).expect("reopen");
    let snapshot = db.snapshot().expect("history");
    assert_eq!(snapshot.unresolved_steps, 1);
    assert_eq!(snapshot.history[0].status, OperationStatus::Preparing);
    assert_eq!(snapshot.history[0].unresolved_steps, 1);
    assert!(db.record_intent(&intent).is_err());

    let mut outcome = StepOutcome {
        key,
        recorded_at: time(5),
        disposition: StepDisposition::Completed {
            change: KnownChange::Changed,
        },
    };
    assert!(db.record_outcome(&outcome).is_err());
    outcome.disposition = StepDisposition::RebootRequired {
        change: ActualChange::Unchanged,
    };
    assert!(db.record_outcome(&outcome).is_err());
    outcome.disposition = StepDisposition::Completed {
        change: KnownChange::Unchanged,
    };
    db.record_outcome(&outcome).expect("outcome");
    assert!(db.record_outcome(&outcome).is_err());
    db.transition_operation(id, OperationStatus::AwaitingConfirmation, time(6))
        .expect("confirm");
    assert!(
        db.transition_operation(id, OperationStatus::Cleaning, time(6))
            .is_err()
    );
    db.transition_operation(id, OperationStatus::Verifying, time(7))
        .expect("verify");
    db.transition_operation(id, OperationStatus::Completed, time(8))
        .expect("complete");
    let snapshot = db.snapshot().expect("snapshot");
    assert_eq!(snapshot.unresolved_steps, 0);
    assert_eq!(snapshot.history[0].status, OperationStatus::Completed);

    // Non-dry-run status still cannot manufacture a reboot requirement.
    let standard = Plan::new(
        plan.id(),
        PlanRevision::new(2).expect("revision"),
        app.id,
        ApplicationScope::Machine,
        PlanMode::Standard,
        time(9),
        time(100),
        plan.steps().to_vec(),
    )
    .expect("revision");
    db.insert_plan(&standard).expect("new immutable revision");
    let operation =
        OperationHeader::new(OperationId::new(), &standard, time(10)).expect("operation");
    let id = operation.id();
    db.begin_operation(&operation).expect("record-only fixture");
    for (status, at) in [
        (OperationStatus::Preparing, 11),
        (OperationStatus::AwaitingConfirmation, 12),
        (OperationStatus::Verifying, 13),
    ] {
        db.transition_operation(id, status, time(at))
            .expect("phase");
    }
    assert!(
        db.transition_operation(id, OperationStatus::RebootRequired, time(14))
            .is_err()
    );
}
