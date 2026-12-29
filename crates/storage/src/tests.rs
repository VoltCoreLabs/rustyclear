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

#[test]
fn additive_v1_migration_preserves_existing_ids_theme_and_journal() {
    use crate::codec::encode;
    use rusqlite::{Connection, params};
    let dir = fixture();
    let path = dir.path().join("state.sqlite3");
    let app = application();
    let plan = plan(app.id);
    let mut op = OperationHeader::new(OperationId::new(), &plan, time(2)).expect("operation");
    op.transition(OperationStatus::Preparing, time(3))
        .expect("phase");
    let intent = StepIntent {
        key: StepKey {
            operation_id: op.id(),
            step_index: 0,
            attempt: NonZeroU32::MIN,
        },
        recorded_at: time(4),
    };
    {
        let mut connection = Connection::open(&path).expect("isolated v1");
        schema::configure(&connection).expect("configure");
        schema::create_v1_fixture(&mut connection).expect("real v1");
        connection
            .execute("UPDATE settings SET theme=2 WHERE singleton=1", [])
            .expect("v1 setting");
        connection
            .execute(
                "INSERT INTO applications(id,record) VALUES(?1,?2)",
                params![app.id.to_string(), encode(&app).expect("record")],
            )
            .expect("v1 application");
        connection
            .execute(
                "INSERT INTO identities(identity,application_id) VALUES(?1,?2)",
                params![encode(&app.identity).expect("key"), app.id.to_string()],
            )
            .expect("v1 identity");
        connection
            .execute(
                "INSERT INTO plans(id,revision,application_id,record) VALUES(?1,?2,?3,?4)",
                params![
                    plan.id().to_string(),
                    plan.revision().get(),
                    app.id.to_string(),
                    encode(&plan).expect("plan")
                ],
            )
            .expect("v1 plan");
        connection.execute("INSERT INTO operations(id,plan_id,plan_revision,application_id,created_at,updated_at,record) VALUES(?1,?2,?3,?4,?5,?6,?7)",
            params![op.id().to_string(),plan.id().to_string(),plan.revision().get(),app.id.to_string(),op.created_at().get(),intent.recorded_at.get(),encode(&op).expect("operation")]).expect("v1 operation");
        connection.execute("INSERT INTO steps(operation_id,step_index,intent,reconciliation) VALUES(?1,0,?2,1)",
            params![op.id().to_string(),encode(&intent).expect("intent")]).expect("v1 unresolved");
    }
    let db = store(&dir).expect("migrate v1");
    assert_eq!(db.schema_version(), 2);
    assert_eq!(db.load_theme().expect("theme"), ThemePreference::Dark);
    assert_eq!(
        db.load_application(app.id).expect("same app"),
        Some(app.clone())
    );
    assert_eq!(
        db.application_id_for_identity(&app.identity)
            .expect("same identity"),
        Some(app.id)
    );
    assert_eq!(
        db.load_plan(plan.id(), plan.revision()).expect("same plan"),
        Some(plan)
    );
    let snapshot = db.snapshot().expect("history");
    assert_eq!(snapshot.history[0].operation_id, op.id());
    assert_eq!(snapshot.unresolved_steps, 1);
    drop(db);
    assert_eq!(
        store(&dir)
            .expect("reopen v2")
            .snapshot()
            .expect("snapshot"),
        snapshot
    );

    let invalid = fixture();
    let path = invalid.path().join("state.sqlite3");
    {
        let mut connection = Connection::open(&path).expect("isolated foreign schema");
        schema::create_v1_fixture(&mut connection).expect("v1");
        connection
            .execute("CREATE TABLE unrelated(n INTEGER)", [])
            .expect("fixture mismatch");
    }
    let before = fs::read(&path).expect("fixture bytes");
    assert!(matches!(
        store(&invalid),
        Err(StorageError::CorruptDatabase)
    ));
    assert_eq!(fs::read(path).expect("unchanged"), before);
}

#[test]
fn inventory_keeps_stable_ids_and_never_rewires_conflicting_owners() {
    use crate::{
        InventoryCoverage, InventoryCoverageStatus as C, InventoryObservation, InventoryRecord,
        InventorySource as S,
    };
    use rustyclear_domain::MsiContext;
    let dir = fixture();
    let mut db = store(&dir).expect("bootstrap");
    let coverage = |source, status, count| InventoryCoverage {
        source,
        status,
        observed: count,
        emitted: count,
        skipped: 0,
        issue_count: 0,
    };
    let observe = |app: &Application, source, registration| InventoryObservation {
        source,
        identity: app.identity.clone(),
        msi_registration: registration,
    };
    let arp = |name: &str| {
        let mut app = application();
        app.identity = IdentityKey::Arp {
            hive: RegistryHive::Machine,
            view: RegistryView::View64,
            key: WindowsText::new(
                format!("Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{name}")
                    .encode_utf16()
                    .collect(),
            )
            .expect("key"),
        };
        app.install_location =
            Some(WindowsText::new("C:\\Fixture".encode_utf16().collect()).expect("path"));
        app
    };
    let a = arp("FixtureCase");
    let first = db
        .reconcile_inventory(
            vec![InventoryRecord {
                application: a.clone(),
                observations: vec![observe(&a, S::ArpMachine64, false)],
            }],
            vec![coverage(S::ArpMachine64, C::Complete, 1)],
        )
        .expect("initial scan");
    let stable = first.applications[0].application.id;
    assert!(first.applications[0].stable_id);
    assert!(
        db.load_application(stable)
            .expect("local metadata")
            .expect("application")
            .install_location
            .is_none()
    );
    let b = arp("fixturecase");
    let refresh = db
        .reconcile_inventory(
            vec![InventoryRecord {
                application: b.clone(),
                observations: vec![observe(&b, S::ArpMachine64, false)],
            }],
            vec![coverage(S::ArpMachine64, C::Partial, 1)],
        )
        .expect("ordinal refresh");
    assert_eq!(refresh.applications[0].application.id, stable);
    assert_eq!(
        db.application_id_for_identity(&b.identity).expect("alias"),
        Some(stable)
    );
    db.reconcile_inventory(vec![], vec![coverage(S::ArpMachine64, C::Partial, 0)])
        .expect("partial empty");
    assert!(db.load_application(stable).expect("prior record").is_some());

    let code = uuid::Uuid::new_v4();
    let arp = arp(&format!("{{{code}}}"));
    db.put_application(&arp).expect("historical ARP");
    let mut msi = application();
    msi.identity = IdentityKey::Msi {
        product_code: code,
        context: MsiContext::Machine,
    };
    msi.installation_type = InstallationType::Msi;
    msi.installation_source = InstallationSource::WindowsInstaller;
    let verified = InventoryRecord {
        application: msi.clone(),
        observations: vec![
            observe(&msi, S::MsiMachine, false),
            observe(&arp, S::ArpMachine64, true),
        ],
    };
    let sources = vec![
        coverage(S::MsiMachine, C::Complete, 1),
        coverage(S::ArpMachine64, C::Complete, 1),
    ];
    let merged = db
        .reconcile_inventory(vec![verified], sources.clone())
        .expect("verified alias");
    assert_eq!(merged.applications[0].application.id, arp.id);
    assert_eq!(
        db.application_id_for_identity(&msi.identity)
            .expect("msi alias"),
        Some(arp.id)
    );

    // Prior verified alias must not collapse distinct current groups when
    // registration proof changes; both remain separate RAM-only rows.
    let mut arp_now = arp.clone();
    arp_now.id = ApplicationId::new();
    let mut msi_now = msi.clone();
    msi_now.id = ApplicationId::new();
    let separate = db
        .reconcile_inventory(
            vec![
                InventoryRecord {
                    application: arp_now.clone(),
                    observations: vec![observe(&arp_now, S::ArpMachine64, false)],
                },
                InventoryRecord {
                    application: msi_now.clone(),
                    observations: vec![observe(&msi_now, S::MsiMachine, false)],
                },
            ],
            sources.clone(),
        )
        .expect("current separation");
    assert_eq!(separate.conflicts, 2);
    assert!(separate.applications.iter().all(|row| !row.stable_id));
    assert_ne!(
        separate.applications[0].application.id,
        separate.applications[1].application.id
    );

    // In a fresh verified MSI-primary group, ARP alone cannot use the old alias.
    let stale_code = uuid::Uuid::new_v4();
    let mut stale_msi = msi.clone();
    stale_msi.id = ApplicationId::new();
    stale_msi.identity = IdentityKey::Msi {
        product_code: stale_code,
        context: MsiContext::Machine,
    };
    let mut stale_arp = arp.clone();
    stale_arp.id = ApplicationId::new();
    stale_arp.identity = IdentityKey::Arp {
        hive: RegistryHive::Machine,
        view: RegistryView::View64,
        key: WindowsText::new(
            format!("Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{{{stale_code}}}")
                .encode_utf16()
                .collect(),
        )
        .expect("key"),
    };
    db.reconcile_inventory(
        vec![InventoryRecord {
            application: stale_msi.clone(),
            observations: vec![
                observe(&stale_msi, S::MsiMachine, false),
                observe(&stale_arp, S::ArpMachine64, true),
            ],
        }],
        sources.clone(),
    )
    .expect("verified primary");
    let stale = db
        .reconcile_inventory(
            vec![InventoryRecord {
                application: stale_arp.clone(),
                observations: vec![observe(&stale_arp, S::ArpMachine64, false)],
            }],
            vec![coverage(S::ArpMachine64, C::Partial, 1)],
        )
        .expect("stale alias reported");
    assert_eq!(stale.conflicts, 1);
    assert!(!stale.applications[0].stable_id);
    assert_eq!(
        db.application_id_for_identity(&stale_arp.identity)
            .expect("historical link unchanged"),
        Some(stale_msi.id)
    );

    // A prior managed MSI alias under this ARP owner is not authority for
    // a distinct unmanaged MSI context in the same scope on a later scan.
    let user_code = uuid::Uuid::new_v4();
    let sid = rustyclear_domain::UserSid::new("S-1-5-21-1-2-3-1001".into()).expect("synthetic SID");
    let mut user_arp = arp.clone();
    user_arp.id = ApplicationId::new();
    user_arp.scope = ApplicationScope::User(sid.clone());
    user_arp.identity = IdentityKey::Arp {
        hive: RegistryHive::User(sid.clone()),
        view: RegistryView::Shared,
        key: WindowsText::new(
            format!("Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{{{user_code}}}")
                .encode_utf16()
                .collect(),
        )
        .expect("key"),
    };
    db.put_application(&user_arp)
        .expect("canonical historical ARP");
    let mut managed = msi.clone();
    managed.id = ApplicationId::new();
    managed.scope = user_arp.scope.clone();
    managed.identity = IdentityKey::Msi {
        product_code: user_code,
        context: MsiContext::UserManaged(sid.clone()),
    };
    let mut unmanaged = managed.clone();
    unmanaged.id = ApplicationId::new();
    unmanaged.identity = IdentityKey::Msi {
        product_code: user_code,
        context: MsiContext::UserUnmanaged(sid),
    };
    let user_coverage = |managed_count, unmanaged_count| {
        vec![
            coverage(S::ArpCurrentUser, C::Complete, 1),
            coverage(S::MsiUserManaged, C::Complete, managed_count),
            coverage(S::MsiUserUnmanaged, C::Complete, unmanaged_count),
        ]
    };
    let managed_group = InventoryRecord {
        application: managed.clone(),
        observations: vec![
            observe(&managed, S::MsiUserManaged, false),
            observe(&user_arp, S::ArpCurrentUser, true),
        ],
    };
    assert!(
        db.reconcile_inventory(
            vec![
                managed_group.clone(),
                InventoryRecord {
                    application: unmanaged.clone(),
                    observations: vec![observe(&unmanaged, S::MsiUserUnmanaged, false)]
                }
            ],
            user_coverage(1, 1)
        )
        .is_err()
    );
    let first = db
        .reconcile_inventory(vec![managed_group], user_coverage(1, 0))
        .expect("unique managed");
    assert_eq!(first.applications[0].application.id, user_arp.id);
    let next = db
        .reconcile_inventory(
            vec![InventoryRecord {
                application: unmanaged.clone(),
                observations: vec![
                    observe(&unmanaged, S::MsiUserUnmanaged, false),
                    observe(&user_arp, S::ArpCurrentUser, true),
                ],
            }],
            user_coverage(0, 1),
        )
        .expect("distinct later context conflict");
    assert_eq!(next.conflicts, 1);
    assert!(!next.applications[0].stable_id);
    assert_eq!(
        db.application_id_for_identity(&managed.identity)
            .expect("managed owner unchanged"),
        Some(user_arp.id)
    );
    assert_eq!(
        db.application_id_for_identity(&unmanaged.identity)
            .expect("no conflicting alias"),
        None
    );

    let code = uuid::Uuid::new_v4();
    let mut historical_arp = arp.clone();
    historical_arp.id = ApplicationId::new();
    historical_arp.identity = IdentityKey::Arp {
        hive: RegistryHive::Machine,
        view: RegistryView::View64,
        key: WindowsText::new(
            format!("Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{{{code}}}")
                .encode_utf16()
                .collect(),
        )
        .expect("key"),
    };
    let mut historical_msi = msi;
    historical_msi.id = ApplicationId::new();
    historical_msi.identity = IdentityKey::Msi {
        product_code: code,
        context: MsiContext::Machine,
    };
    db.put_application(&historical_arp)
        .expect("separate historical ARP");
    db.put_application(&historical_msi)
        .expect("separate historical MSI");
    let conflicting = InventoryRecord {
        application: historical_msi.clone(),
        observations: vec![
            observe(&historical_msi, S::MsiMachine, false),
            observe(&historical_arp, S::ArpMachine64, true),
        ],
    };
    let result = db
        .reconcile_inventory(vec![conflicting], sources)
        .expect("explicit conflict");
    assert_eq!(result.conflicts, 1);
    assert!(!result.applications[0].stable_id);
    assert_eq!(
        db.application_id_for_identity(&historical_arp.identity)
            .expect("unchanged ARP"),
        Some(historical_arp.id)
    );
    assert_eq!(
        db.application_id_for_identity(&historical_msi.identity)
            .expect("unchanged MSI"),
        Some(historical_msi.id)
    );
    drop(db);
    let reopened = store(&dir).expect("reopen");
    assert_eq!(
        reopened
            .application_id_for_identity(&b.identity)
            .expect("durable ordinal alias"),
        Some(stable)
    );
}
