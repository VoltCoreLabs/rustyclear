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
    assert_eq!(db.schema_version(), schema::SCHEMA_VERSION);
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
            .expect("reopen migrated database")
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
                details: Default::default(),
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
                details: Default::default(),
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
        details: Default::default(),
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
                    details: Default::default(),
                    application: arp_now.clone(),
                    observations: vec![observe(&arp_now, S::ArpMachine64, false)],
                },
                InventoryRecord {
                    details: Default::default(),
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
            details: Default::default(),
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
                details: Default::default(),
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
        details: Default::default(),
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
                    details: Default::default(),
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
                details: Default::default(),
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
        details: Default::default(),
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

#[test]
fn v2_review_migration_binds_exact_observed_alias_revision_and_clock() {
    use crate::{
        DryRunRequest, InventoryCoverage, InventoryCoverageStatus, InventoryObservationToken,
        InventorySource, PlanVersion,
        codec::{decode, encode},
    };
    use rusqlite::{Connection, params};
    use rustyclear_domain::MsiContext;
    let dir = fixture();
    let path = dir.path().join("state.sqlite3");
    let code = uuid::Uuid::new_v4();
    let scan_id = uuid::Uuid::new_v4();
    let mut app = application();
    app.identity = IdentityKey::Arp {
        hive: RegistryHive::Machine,
        view: RegistryView::View64,
        key: WindowsText::new(
            format!("Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{{{code}}}")
                .encode_utf16()
                .collect(),
        )
        .expect("key"),
    };
    app.observed_at = time(1000);
    app.installation_type = InstallationType::Msi;
    app.installation_source = InstallationSource::WindowsInstaller;
    let observed_identity = IdentityKey::Msi {
        product_code: code,
        context: MsiContext::Machine,
    };
    let coverage = vec![
        InventoryCoverage {
            source: InventorySource::ArpMachine64,
            status: InventoryCoverageStatus::Complete,
            observed: 1,
            emitted: 1,
            skipped: 0,
            issue_count: 0,
        },
        InventoryCoverage {
            source: InventorySource::MsiMachine,
            status: InventoryCoverageStatus::Complete,
            observed: 1,
            emitted: 1,
            skipped: 0,
            issue_count: 0,
        },
    ];
    // Actual v2 schema with a committed historical ARP primary + MSI alias.
    {
        let mut connection = Connection::open(&path).expect("isolated v2");
        schema::configure(&connection).expect("config");
        schema::create_v2_fixture(&mut connection).expect("v2");
        connection
            .execute("UPDATE settings SET theme=2 WHERE singleton=1", [])
            .expect("theme");
        connection
            .execute(
                "INSERT INTO applications(id,record) VALUES(?1,?2)",
                params![app.id.to_string(), encode(&app).expect("app")],
            )
            .expect("app");
        connection
            .execute(
                "INSERT INTO identities(identity,application_id) VALUES(?1,?2)",
                params![encode(&app.identity).expect("primary"), app.id.to_string()],
            )
            .expect("primary");
        connection
            .execute(
                "INSERT INTO scans(id,observed_at,coverage,conflicts) VALUES(?1,1005,?2,0)",
                params![scan_id.to_string(), encode(&coverage).expect("coverage")],
            )
            .expect("scan");
        connection.execute("INSERT INTO identity_aliases(identity,application_id,proof,first_scan) VALUES(?1,?2,2,?3)",params![encode(&observed_identity).expect("alias"),app.id.to_string(),scan_id.to_string()]).expect("alias");
        for (identity, source, registration) in [
            (&app.identity, InventorySource::ArpMachine64, true),
            (&observed_identity, InventorySource::MsiMachine, false),
        ] {
            connection.execute("INSERT INTO sources(identity,source,application_id,last_scan,observed_at,msi_registration) VALUES(?1,?2,?3,?4,1000,?5)",
                params![encode(identity).expect("source"),source as u8,app.id.to_string(),scan_id.to_string(),registration]).expect("source");
        }
    }
    let mut db = store(&dir).expect("migrate v2");
    assert_eq!(db.schema_version(), schema::SCHEMA_VERSION);
    assert_eq!(db.load_theme().expect("theme"), ThemePreference::Dark);
    assert_eq!(
        db.load_application(app.id).expect("application"),
        Some(app.clone())
    );
    assert_eq!(
        db.application_id_for_identity(&observed_identity)
            .expect("alias"),
        Some(app.id)
    );
    let mut request = DryRunRequest {
        observation: InventoryObservationToken(scan_id),
        application_id: app.id,
        expected_identity: observed_identity.clone(),
        expected_scope: app.scope.clone(),
        expected_observed_at: app.observed_at,
        previous: None,
    };
    // Contradictory v2 source code exists in coverage but does not match MSI identity.
    db.connection
        .execute(
            "UPDATE sources SET source=?2 WHERE identity=?1",
            params![
                encode(&observed_identity).expect("key"),
                InventorySource::ArpMachine64 as u8
            ],
        )
        .expect("fixture contradiction");
    assert!(db.create_dry_run_plan_at(&request, time(1100)).is_err());
    db.connection
        .execute(
            "UPDATE sources SET source=?2 WHERE identity=?1",
            params![
                encode(&observed_identity).expect("key"),
                InventorySource::MsiMachine as u8
            ],
        )
        .expect("fixture corrected");
    let review = db
        .create_dry_run_plan_at(&request, time(1100))
        .expect("review");
    assert_eq!(review.plan.mode(), PlanMode::DryRun);
    assert_eq!(review.plan.expires_at(), time(301_000));
    assert_eq!(review.observed_identity, observed_identity);
    assert_eq!(
        review
            .plan
            .steps()
            .iter()
            .map(|step| step.action)
            .collect::<Vec<_>>(),
        [PlanAction::Review, PlanAction::Verify]
    );
    let binding:(String,Vec<u8>,i64)=db.connection.query_row(
        "SELECT scan_id,observed_identity,observed_at FROM dry_run_reviews WHERE plan_id=?1 AND revision=1",
        [review.plan.id().to_string()],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?))
    ).expect("actual binding");
    assert_eq!(binding.0, scan_id.to_string());
    assert_eq!(
        decode::<IdentityKey>(&binding.1).expect("identity"),
        observed_identity
    );
    assert_eq!(binding.2, 1000);
    let operation = OperationHeader::new(OperationId::new(), &review.plan, time(1101))
        .expect("fixture attempt");
    assert!(db.begin_operation(&operation).is_err());
    let first = PlanVersion {
        id: review.plan.id(),
        revision: review.plan.revision(),
    };
    request.previous = Some(first);
    let second = db
        .create_dry_run_plan_at(&request, time(1101))
        .expect("next revision");
    assert_eq!(second.plan.id(), first.id);
    assert_eq!(second.plan.revision().get(), 2);
    assert_eq!(
        db.load_plan(first.id, first.revision).expect("immutable"),
        Some(review.plan.clone())
    );
    assert!(db.create_dry_run_plan_at(&request, time(1102)).is_err());

    request.previous = None;
    // New PlanId cannot bypass previous persisted review high-water.
    assert!(db.create_dry_run_plan_at(&request, time(1100)).is_err());
    let forged = Plan::new(
        first.id,
        PlanRevision::new(3).expect("revision"),
        app.id,
        app.scope.clone(),
        PlanMode::Standard,
        time(1102),
        time(2000),
        review.plan.steps().to_vec(),
    )
    .expect("fixture promoted mode");
    assert!(db.insert_plan(&forged).is_err());
    let forged_op = OperationHeader::new(OperationId::new(), &forged, time(1103))
        .expect("fixture promoted operation");
    assert!(db.begin_operation(&forged_op).is_err());
    assert!(db.create_dry_run_plan_at(&request, time(1004)).is_err()); // rollback before committed scan
    assert!(db.create_dry_run_plan_at(&request, time(301_000)).is_err()); // strict expiry
    let mut wrong = request.clone();
    wrong.expected_identity = app.identity.clone();
    wrong.expected_observed_at = time(1001);
    assert!(db.create_dry_run_plan_at(&wrong, time(1102)).is_err());
    wrong = request.clone();
    wrong.observation = InventoryObservationToken(uuid::Uuid::new_v4());
    assert!(db.create_dry_run_plan_at(&wrong, time(1102)).is_err());
    wrong = request.clone();
    wrong.application_id = ApplicationId::new();
    assert!(db.create_dry_run_plan_at(&wrong, time(1102)).is_err());
    db.reconcile_inventory(
        vec![],
        vec![InventoryCoverage {
            source: InventorySource::ArpMachine64,
            status: InventoryCoverageStatus::Partial,
            observed: 0,
            emitted: 0,
            skipped: 0,
            issue_count: 0,
        }],
    )
    .expect("new incomplete scan");
    assert!(db.create_dry_run_plan_at(&request, time(1102)).is_err());
    let count: u32 = db
        .connection
        .query_row("SELECT COUNT(*) FROM dry_run_reviews", [], |row| row.get(0))
        .expect("reviews");
    assert_eq!(count, 2);
    assert!(db.snapshot().expect("history").history.is_empty());
    drop(db);
    let db = store(&dir).expect("reopen v3");
    assert_eq!(
        db.load_plan(first.id, first.revision).expect("persisted"),
        Some(review.plan)
    );
    assert!(db.snapshot().expect("history").history.is_empty());
}

#[test]
fn v3_layout_migration_preserves_existing_catalogue_review_and_journal() {
    use crate::{
        CatalogDensity, CatalogSortColumn, InventoryCoverage, InventoryCoverageStatus,
        InventorySource, ProgramTablePreferences, codec::encode,
    };
    use rusqlite::{Connection, params};
    let dir = fixture();
    let path = dir.path().join("state.sqlite3");
    let mut app = application();
    app.identity = IdentityKey::Arp {
        hive: RegistryHive::Machine,
        view: RegistryView::View64,
        key: WindowsText::new(
            r"Software\Microsoft\Windows\CurrentVersion\Uninstall\Fixture"
                .encode_utf16()
                .collect(),
        )
        .expect("key"),
    };
    let review_plan = plan(app.id);
    let mut operation =
        OperationHeader::new(OperationId::new(), &review_plan, time(2)).expect("operation");
    operation
        .transition(OperationStatus::Preparing, time(3))
        .expect("prepare");
    let intent = StepIntent {
        key: StepKey {
            operation_id: operation.id(),
            step_index: 0,
            attempt: NonZeroU32::MIN,
        },
        recorded_at: time(4),
    };
    let alias = IdentityKey::Arp {
        hive: RegistryHive::Machine,
        view: RegistryView::View64,
        key: WindowsText::new(
            r"software\microsoft\windows\currentversion\uninstall\fixture"
                .encode_utf16()
                .collect(),
        )
        .expect("alias"),
    };

    let scan = uuid::Uuid::new_v4().to_string();
    let coverage = vec![InventoryCoverage {
        source: InventorySource::ArpMachine64,
        status: InventoryCoverageStatus::Complete,
        observed: 1,
        emitted: 1,
        skipped: 0,
        issue_count: 0,
    }];
    {
        let mut connection = Connection::open(&path).expect("fixture");
        schema::configure(&connection).expect("configuration");
        schema::create_v3_fixture(&mut connection).expect("v3");
        connection
            .execute("UPDATE settings SET theme=2 WHERE singleton=1", [])
            .expect("theme");
        connection
            .execute(
                "INSERT INTO applications(id,record) VALUES(?1,?2)",
                params![app.id.to_string(), encode(&app).expect("application")],
            )
            .expect("app");
        connection
            .execute(
                "INSERT INTO identities(identity,application_id) VALUES(?1,?2)",
                params![encode(&app.identity).expect("identity"), app.id.to_string()],
            )
            .expect("identity");
        connection
            .execute(
                "INSERT INTO scans(id,observed_at,coverage,conflicts) VALUES(?1,1,?2,0)",
                params![scan, encode(&coverage).expect("coverage")],
            )
            .expect("scan");
        connection.execute("INSERT INTO identity_aliases(identity,application_id,proof,first_scan) VALUES(?1,?2,1,?3)",params![encode(&alias).expect("alias"),app.id.to_string(),scan]).expect("alias");
        connection.execute("INSERT INTO sources(identity,source,application_id,last_scan,observed_at,msi_registration) VALUES(?1,2,?2,?3,1,0)",params![encode(&app.identity).expect("source"),app.id.to_string(),scan]).expect("source");
        connection
            .execute(
                "INSERT INTO plans(id,revision,application_id,record) VALUES(?1,1,?2,?3)",
                params![
                    review_plan.id().to_string(),
                    app.id.to_string(),
                    encode(&review_plan).expect("plan")
                ],
            )
            .expect("plan");
        // Legacy journal and a separate bound preview family survive the additive migration.
        connection.execute("INSERT INTO operations(id,plan_id,plan_revision,application_id,created_at,updated_at,record) VALUES(?1,?2,1,?3,2,3,?4)",params![operation.id().to_string(),review_plan.id().to_string(),app.id.to_string(),encode(&operation).expect("operation")]).expect("operation");
        connection.execute("INSERT INTO steps(operation_id,step_index,intent,outcome,reconciliation) VALUES(?1,0,?2,NULL,0)",params![operation.id().to_string(),encode(&intent).expect("intent")]).expect("step");
        let preview = plan(app.id);
        connection
            .execute(
                "INSERT INTO plans(id,revision,application_id,record) VALUES(?1,1,?2,?3)",
                params![
                    preview.id().to_string(),
                    app.id.to_string(),
                    encode(&preview).expect("plan")
                ],
            )
            .expect("preview plan");
        connection.execute("INSERT INTO dry_run_reviews(plan_id,revision,scan_id,observed_identity,observed_at) VALUES(?1,1,?2,?3,1)",params![preview.id().to_string(),scan,encode(&app.identity).expect("identity")]).expect("binding");
    }
    let mut db = store(&dir).expect("migration");
    assert_eq!(db.schema_version(), schema::SCHEMA_VERSION);
    assert_eq!(db.load_theme().expect("theme"), ThemePreference::Dark);
    assert_eq!(
        db.application_id_for_identity(&alias).expect("alias"),
        Some(app.id)
    );
    assert_eq!(db.load_application(app.id).expect("app"), Some(app));
    let snapshot = db.snapshot().expect("snapshot");
    assert_eq!(snapshot.history.len(), 1);
    assert_eq!(snapshot.unresolved_steps, 1);
    let count: i64 = db
        .connection
        .query_row("SELECT COUNT(*) FROM dry_run_reviews", [], |row| row.get(0))
        .expect("review");
    assert_eq!(count, 1);
    let count: i64 = db
        .connection
        .query_row("SELECT COUNT(*) FROM source_metadata", [], |row| row.get(0))
        .expect("legacy unknown");
    assert_eq!(count, 0);
    let mut saved = ProgramTablePreferences::default();
    assert_eq!(
        db.load_program_table_preferences().expect("defaults"),
        saved
    );
    assert_eq!(saved.inspector_width, 340);
    saved.widths[0] = 420;
    saved.visible[1] = false;
    saved.sort = CatalogSortColumn::Size;
    saved.descending = true;
    saved.density = CatalogDensity::Compact;
    saved.inspector_width = 470;
    db.save_program_table_preferences(&saved).expect("save");
    let mut invalid = saved;
    invalid.visible[0] = false;
    assert!(db.save_program_table_preferences(&invalid).is_err());
    invalid = saved;
    invalid.sort = CatalogSortColumn::Version;
    assert!(db.save_program_table_preferences(&invalid).is_err());
    invalid = saved;
    invalid.inspector_width = 481;
    assert!(db.save_program_table_preferences(&invalid).is_err());
    drop(db);
    let db = store(&dir).expect("reopen");
    assert_eq!(
        db.snapshot().expect("snapshot").program_table_preferences,
        saved
    );
}

#[test]
fn source_metadata_persists_only_safe_field_states() {
    use crate::{
        InventoryCoverage, InventoryCoverageStatus, InventoryDetails, InventoryObservation,
        InventoryRecord, InventorySource, RegistrationField as F, RegistrationFieldValue,
        RegistrationFlag, RegistrationMetadata, RegistrationState as V,
    };
    let dir = fixture();
    let mut db = store(&dir).expect("store");
    let mut app = application();
    app.architecture = Architecture::Unknown;
    let wide = |value: &str| WindowsText::new(value.encode_utf16().collect()).expect("fixture");
    app.identity = IdentityKey::Arp {
        hive: RegistryHive::Machine,
        view: RegistryView::View64,
        key: wide(r"Software\Microsoft\Windows\CurrentVersion\Uninstall\FixtureSafe"),
    };
    let source = InventorySource::ArpMachine64;
    let location = wide(r"C:\PrivateFixturePath");
    app.install_location = Some(location.clone());
    app.protection = Protection::Protected;
    let fields = F::ALL
        .into_iter()
        .map(|field| RegistrationFieldValue {
            field,
            state: match field {
                F::InstallLocation => V::Text {
                    byte_count: (location.as_wide().len() * 2) as u32,
                    safe_text: Some(location.clone()),
                },
                F::DisplayIcon | F::UninstallString => V::Text {
                    byte_count: 200,
                    safe_text: None,
                },
                F::NoRemove => V::Dword { value: 1 },
                F::SystemComponent => V::Dword { value: 0 },
                F::Publisher => V::Unavailable,
                _ => V::Missing,
            },
        })
        .collect();
    let details = InventoryDetails {
        registrations: vec![RegistrationMetadata {
            source,
            identity: app.identity.clone(),
            fields,
        }],
        display_icon_raw: Some(wide(r"C:\PrivateFixtureIcon.exe")),
        ..Default::default()
    };
    assert_eq!(details.no_remove(), RegistrationFlag::Set);
    assert_eq!(details.system_component(), RegistrationFlag::Clear);
    let record = InventoryRecord {
        application: app.clone(),
        observations: vec![InventoryObservation {
            source,
            identity: app.identity.clone(),
            msi_registration: false,
        }],
        details,
    };
    let coverage = vec![InventoryCoverage {
        source,
        status: InventoryCoverageStatus::Complete,
        observed: 1,
        emitted: 1,
        skipped: 0,
        issue_count: 0,
    }];
    let mut unevidenced = record.clone();
    unevidenced.application.architecture = Architecture::X64;
    assert!(
        db.reconcile_inventory(vec![unevidenced], coverage.clone())
            .is_err()
    );
    let mut invalid = record.clone();
    invalid.details.registrations[0].fields[F::UninstallString as usize].state = V::Text {
        byte_count: 200,
        safe_text: Some(wide("private fixture command")),
    };
    assert!(
        db.reconcile_inventory(vec![invalid], coverage.clone())
            .is_err()
    );
    let committed = db
        .reconcile_inventory(vec![record], coverage)
        .expect("commit");
    assert!(committed.applications[0].stable_id);
    let bytes: Vec<u8> = db
        .connection
        .query_row("SELECT record FROM source_metadata", [], |row| row.get(0))
        .expect("summary");
    let json = String::from_utf8(bytes).expect("summary");
    assert!(json.contains("no_remove") && json.contains("unavailable"));
    assert!(
        !json.contains("PrivateFixture")
            && !json.contains("private fixture command")
            && !json.contains("safe_text")
    );
    assert!(
        db.load_application(app.id)
            .expect("app")
            .expect("present")
            .install_location
            .is_none()
    );
}

#[test]
fn shell_v4_migration_preserves_layout_theme_and_validates_geometry() {
    use crate::{
        CatalogDensity, CatalogSortColumn, ProgramTablePreferences, ShellPreferences,
        SidebarPreference, WindowGeometry,
    };
    let dir = fixture();
    let path = dir.path().join("state.sqlite3");
    let mut previous = ProgramTablePreferences::default();
    previous.widths[0] = 420;
    previous.density = CatalogDensity::Compact;
    previous.visible[1] = false;
    previous.sort = CatalogSortColumn::Size;
    previous.descending = true;
    previous.inspector_width = 455;
    {
        let mut connection = rusqlite::Connection::open(&path).expect("fixture");
        schema::configure(&connection).expect("config");
        schema::create_v4_fixture(&mut connection).expect("v4");
        connection
            .execute("UPDATE settings SET theme=2 WHERE singleton=1", [])
            .expect("theme");
        connection.execute("UPDATE program_table_preferences SET name_width=420,density=1,visible_mask=61,sort_column=3,descending=1,inspector_width=455 WHERE singleton=1",[]).expect("layout");
    }
    let mut db = store(&dir).expect("migrate v4");
    assert_eq!(db.schema_version(), schema::SCHEMA_VERSION);
    assert_eq!(
        db.snapshot().expect("old layout").program_table_preferences,
        previous
    );
    assert_eq!(db.load_theme().expect("old theme"), ThemePreference::Dark);
    assert_eq!(
        db.load_shell_preferences().expect("no previous placement"),
        ShellPreferences::default()
    );
    let saved = ShellPreferences {
        window: Some(WindowGeometry::new(-1920, -120, 1440, 900, 144).expect("bounded geometry")),
        sidebar: SidebarPreference::Wide,
        groups_expanded: [false, true, false],
    };
    db.save_shell_preferences(&saved).expect("save");
    let mut invalid = saved;
    invalid.window.as_mut().expect("fixture").client_width = 959;
    assert!(db.save_shell_preferences(&invalid).is_err());
    assert!(
        db.connection
            .execute(
                "UPDATE shell_preferences SET window_x=NULL WHERE singleton=1",
                []
            )
            .is_err()
    );
    assert!(
        db.connection
            .execute(
                "UPDATE shell_preferences SET sidebar=2.5 WHERE singleton=1",
                []
            )
            .is_err()
    );
    assert!(
        db.connection
            .execute(
                "UPDATE shell_preferences SET group_mask=8 WHERE singleton=1",
                []
            )
            .is_err()
    );
    assert_eq!(
        db.load_shell_preferences().expect("old shell unchanged"),
        saved
    );
    drop(db);
    let mut reopened = store(&dir).expect("reopen");
    let snapshot = reopened.snapshot().expect("snapshot");
    assert_eq!(snapshot.shell_preferences, saved);
    assert_eq!(snapshot.program_table_preferences, previous);
    assert_eq!(snapshot.theme, ThemePreference::Dark);
    let reset = ShellPreferences {
        window: None,
        sidebar: SidebarPreference::Compact,
        groups_expanded: [false; 3],
    };
    reopened
        .save_shell_preferences(&reset)
        .expect("explicit valid absent geometry");
    assert_eq!(
        reopened
            .load_shell_preferences()
            .expect("no saved geometry"),
        reset
    );
}

#[test]
fn v6_history_preserves_legacy_gaps_and_records_exact_new_phase_and_name() {
    use crate::{HistoryApplicationName, HistoryScope, SidebarPreference, codec::encode};
    use rusqlite::{Connection, params};
    use rustyclear_domain::{
        ActualChange, FailureKind, FailureStage, NativeErrorCode, OperationAuditEvent,
        OperationFailure,
    };
    let dir = fixture();
    let path = dir.path().join("state.sqlite3");
    let mut app = application();
    app.name = "Legacy current name".into();
    let old_plan = plan(app.id);
    let mut old = OperationHeader::new(OperationId::new(), &old_plan, time(2)).expect("legacy");
    old.transition(OperationStatus::Preparing, time(3))
        .expect("legacy phase");
    let old_intent = StepIntent {
        key: StepKey {
            operation_id: old.id(),
            step_index: 0,
            attempt: NonZeroU32::MIN,
        },
        recorded_at: time(4),
    };
    {
        let mut connection = Connection::open(&path).expect("fixture");
        schema::configure(&connection).expect("config");
        schema::create_v5_fixture(&mut connection).expect("actual v5");
        connection
            .execute(
                "UPDATE shell_preferences SET sidebar=2,group_mask=3 WHERE singleton=1",
                [],
            )
            .expect("old shell");
        connection
            .execute(
                "INSERT INTO applications(id,record) VALUES(?1,?2)",
                params![app.id.to_string(), encode(&app).expect("app")],
            )
            .expect("app");
        connection
            .execute(
                "INSERT INTO identities(identity,application_id) VALUES(?1,?2)",
                params![encode(&app.identity).expect("identity"), app.id.to_string()],
            )
            .expect("identity");
        connection
            .execute(
                "INSERT INTO plans(id,revision,application_id,record) VALUES(?1,1,?2,?3)",
                params![
                    old_plan.id().to_string(),
                    app.id.to_string(),
                    encode(&old_plan).expect("plan")
                ],
            )
            .expect("plan");
        connection.execute("INSERT INTO operations(id,plan_id,plan_revision,application_id,created_at,updated_at,record) VALUES(?1,?2,1,?3,2,5,?4)",params![old.id().to_string(),old_plan.id().to_string(),app.id.to_string(),encode(&old).expect("header")]).expect("legacy operation");
        connection.execute("INSERT INTO steps(operation_id,step_index,intent,outcome,reconciliation) VALUES(?1,0,?2,NULL,1)",params![old.id().to_string(),encode(&old_intent).expect("intent")]).expect("legacy unresolved");
        // Preserve actual old markers and an intentionally absent old outcome
        // payload. No reconstruction of old phase or missing disposition.
        for (index, event, at) in [
            (None, 1u8, 2i64),
            (None, 4, 3),
            (Some(0u32), 2, 4),
            (Some(0), 3, 5),
        ] {
            connection.execute("INSERT INTO audit(operation_id,step_index,event,recorded_at) VALUES(?1,?2,?3,?4)",params![old.id().to_string(),index,event,at]).expect("old audit");
        }
    }
    let mut db = store(&dir).expect("migrate v5");
    assert_eq!(db.schema_version(), schema::SCHEMA_VERSION);
    assert_eq!(
        db.load_shell_preferences().expect("legacy prefs").sidebar,
        SidebarPreference::Compact
    );
    let watermark: i64 = db
        .connection
        .query_row(
            "SELECT legacy_audit_through FROM history_version WHERE singleton=1",
            [],
            |row| row.get(0),
        )
        .expect("watermark");
    assert_eq!(watermark, 4);
    let detail = db
        .history_detail(old.id())
        .expect("legacy history")
        .expect("present");
    assert_eq!(
        detail.entry.application_name,
        HistoryApplicationName::CurrentRegistration("Legacy current name".into())
    );
    assert_eq!(detail.entry.plan_mode, PlanMode::DryRun);
    assert_eq!(detail.entry.scope, HistoryScope::Machine);
    assert_eq!(
        (
            detail.planned_steps,
            detail.recorded_steps,
            detail.legacy_phase_events
        ),
        (1, 1, 1)
    );
    assert_eq!(detail.entry.failure, None);
    assert_eq!(detail.steps.rows[0].intent, old_intent);
    assert!(detail.steps.rows[0].outcome.is_none() && detail.steps.rows[0].requires_reconciliation);
    assert!(matches!(
        detail.audit.rows[1].event,
        OperationAuditEvent::LegacyPhaseTransition
    ));
    assert!(matches!(
        detail.audit.rows[3].event,
        OperationAuditEvent::LegacyStepOutcomeMissing { step_index: 0 }
    ));
    // New operation freezes the actual current name, not later app updates.
    app.name = "Recorded at start".into();
    db.put_application(&app).expect("updated app");
    let new_plan = plan(app.id);
    db.insert_plan(&new_plan).expect("plan");
    let new = OperationHeader::new(OperationId::new(), &new_plan, time(10)).expect("new");
    db.begin_operation(&new).expect("begin");
    let before = db
        .history_detail(new.id())
        .expect("initial detail")
        .expect("present")
        .stamp;
    db.transition_operation(new.id(), OperationStatus::Preparing, time(10))
        .expect("same timestamp real phase");
    let after = db
        .history_detail(new.id())
        .expect("next detail")
        .expect("present")
        .stamp;
    assert_eq!(before.updated_at, after.updated_at);
    assert_ne!(before.audit_high_water, after.audit_high_water);
    app.name = "Later registration".into();
    db.put_application(&app).expect("changed current name");
    let intent = StepIntent {
        key: StepKey {
            operation_id: new.id(),
            step_index: 0,
            attempt: NonZeroU32::MIN,
        },
        recorded_at: time(11),
    };
    db.record_intent(&intent).expect("record intent");
    let step_failure = OperationFailure {
        kind: FailureKind::AccessDenied,
        code: Some(NativeErrorCode::Win32(5)),
        stage: FailureStage::Preparing,
    };
    db.record_outcome(&StepOutcome {
        key: intent.key,
        recorded_at: time(12),
        disposition: StepDisposition::Failed {
            failure: step_failure,
            change: ActualChange::Unchanged,
        },
    })
    .expect("actual fixture outcome");
    let failure = OperationFailure {
        kind: FailureKind::Native,
        code: Some(NativeErrorCode::HResult(-2_147_024_891)),
        stage: FailureStage::Preparing,
    };
    let wrong = OperationFailure {
        stage: FailureStage::Cleaning,
        ..failure
    };
    assert!(
        db.transition_operation_with_failure(
            new.id(),
            OperationStatus::Failed,
            time(13),
            Some(wrong)
        )
        .is_err()
    );
    db.transition_operation_with_failure(
        new.id(),
        OperationStatus::Failed,
        time(13),
        Some(failure),
    )
    .expect("typed phase failure");
    let detail = db
        .history_detail(new.id())
        .expect("new detail")
        .expect("present");
    assert_eq!(
        detail.entry.application_name,
        HistoryApplicationName::RecordedAtStart("Recorded at start".into())
    );
    assert_eq!(detail.entry.failure, Some(failure));
    assert_eq!(detail.legacy_phase_events, 0);
    assert_eq!(detail.audit_events, 5);
    assert_eq!(detail.stamp, detail.audit.stamp);
    assert_eq!(detail.stamp, detail.steps.stamp);
    assert!(
        matches!(detail.steps.rows[0].outcome.as_ref().expect("actual").disposition,StepDisposition::Failed{failure:actual,..} if actual==step_failure)
    );
    assert!(
        matches!(detail.audit.rows[4].event,OperationAuditEvent::PhaseTransition(transition) if transition.previous==OperationStatus::Preparing && transition.next==OperationStatus::Failed && transition.failure==Some(failure))
    );
    let first = db.history_page_after(None, 1).expect("list");
    assert_eq!(first.rows[0].operation_id, new.id());
    let older = db.history_page_after(first.next, 1).expect("next");
    assert_eq!(older.rows[0].operation_id, old.id());
    assert!(older.next.is_none());
    let a = db
        .history_audit_page(new.id(), None, 2)
        .expect("audit page one");
    let b = db
        .history_audit_page(new.id(), a.next, 2)
        .expect("audit page two");
    let c = db
        .history_audit_page(new.id(), b.next, 2)
        .expect("audit last");
    assert_eq!((a.rows.len(), b.rows.len(), c.rows.len()), (2, 2, 1));
    assert_eq!(a.stamp, c.stamp);
    assert!(c.next.is_none());
    assert!(
        db.history_audit_page(
            new.id(),
            Some(rustyclear_domain::AuditSequence::new(1).expect("foreign cursor")),
            2
        )
        .is_err()
    );
    assert!(db.history_step_page(new.id(), None, 101).is_err());
    assert!(db.history_page_after(None, 101).is_err());
    drop(db);
    let db = store(&dir).expect("reopen");
    assert_eq!(
        db.history_detail(new.id())
            .expect("reopen")
            .expect("present"),
        detail
    );
    // New outcome failures must match the preceding actual typed phase;
    // a known-success code or another phase is corruption, not legacy evidence.
    let actual = detail.steps.rows[0]
        .outcome
        .as_ref()
        .expect("actual fixture outcome");
    for invalid in [
        OperationFailure {
            code: Some(NativeErrorCode::Win32(3010)),
            ..step_failure
        },
        OperationFailure {
            stage: FailureStage::Cleaning,
            ..step_failure
        },
    ] {
        let mut forged = actual.clone();
        forged.disposition = StepDisposition::Failed {
            failure: invalid,
            change: ActualChange::Unchanged,
        };
        db.connection
            .execute(
                "UPDATE steps SET outcome=?2 WHERE operation_id=?1 AND step_index=0",
                params![
                    new.id().to_string(),
                    encode(&forged).expect("fixture forged")
                ],
            )
            .expect("fixture only");
        assert!(db.history_detail(new.id()).is_err());
    }
    db.connection
        .execute(
            "UPDATE steps SET outcome=?2 WHERE operation_id=?1 AND step_index=0",
            params![
                new.id().to_string(),
                encode(actual).expect("actual fixture")
            ],
        )
        .expect("restore fixture");
    assert_eq!(
        db.history_detail(new.id())
            .expect("restored fixture")
            .expect("present"),
        detail
    );
    // In this disposable fixture, a new missing phase detail must be corruption,
    // never a fabricated legacy event. Do not repair or alter actual user DB.
    db.connection
        .execute(
            "DELETE FROM audit_phase_transitions WHERE audit_sequence=?1",
            [detail.audit.rows[4].sequence.get()],
        )
        .expect("fixture corruption");
    assert!(db.history_detail(new.id()).is_err());
}

#[test]
fn history_distinguishes_reboot_partial_and_unresolved_effects_without_execution() {
    use rustyclear_domain::{
        FailureKind, FailureStage, NativeErrorCode, OperationFailure, Precondition,
    };
    let dir = fixture();
    let mut db = store(&dir).expect("store");
    let app = application();
    db.put_application(&app).expect("app");
    let failure = OperationFailure {
        kind: FailureKind::Native,
        code: Some(NativeErrorCode::Win32(5)),
        stage: FailureStage::Uninstalling,
    };
    for disposition in [
        StepDisposition::RebootRequired {
            change: ActualChange::Changed,
        },
        StepDisposition::Failed {
            failure,
            change: ActualChange::Changed,
        },
        StepDisposition::Uncertain { failure },
    ] {
        let plan = Plan::new(
            PlanId::new(),
            PlanRevision::new(1).unwrap(),
            app.id,
            ApplicationScope::Machine,
            PlanMode::Standard,
            time(1),
            time(100),
            vec![PlanStep {
                index: 0,
                action: PlanAction::Uninstall,
                target: PlanTarget::Application(app.id),
                preconditions: vec![
                    Precondition::ScopeVerified,
                    Precondition::IdentityRevalidated,
                    Precondition::ProtectionChecked,
                    Precondition::ConfirmationBoundToRevision,
                ],
            }],
        )
        .expect("synthetic recorded plan");
        db.insert_plan(&plan).expect("plan");
        let operation = OperationHeader::new(OperationId::new(), &plan, time(2)).expect("header");
        let id = operation.id();
        db.begin_operation(&operation).expect("begin");
        db.transition_operation(id, OperationStatus::Preparing, time(3))
            .expect("prepare");
        db.transition_operation(id, OperationStatus::AwaitingConfirmation, time(4))
            .expect("confirm record only");
        db.transition_operation(id, OperationStatus::Uninstalling, time(5))
            .expect("phase record only");
        let key = StepKey {
            operation_id: id,
            step_index: 0,
            attempt: NonZeroU32::MIN,
        };
        db.record_intent(&StepIntent {
            key,
            recorded_at: time(6),
        })
        .expect("intent fixture");
        db.record_outcome(&StepOutcome {
            key,
            recorded_at: time(7),
            disposition,
        })
        .expect("outcome fixture");
        let expected = match disposition {
            StepDisposition::RebootRequired { .. } => {
                db.transition_operation(id, OperationStatus::RebootRequired, time(8))
                    .expect("suspended");
                OperationStatus::RebootRequired
            }
            StepDisposition::Failed { .. } => {
                db.transition_operation_with_failure(
                    id,
                    OperationStatus::PartiallyCompleted,
                    time(8),
                    Some(failure),
                )
                .expect("partial record");
                OperationStatus::PartiallyCompleted
            }
            StepDisposition::Uncertain { .. } => {
                assert!(
                    db.transition_operation(id, OperationStatus::PartiallyCompleted, time(8))
                        .is_err()
                );
                OperationStatus::Uninstalling
            }
            _ => unreachable!(),
        };
        let detail = db
            .history_detail(id)
            .expect("actual detail")
            .expect("present");
        assert_eq!(detail.entry.plan_mode, PlanMode::Standard);
        assert_eq!(detail.entry.status, expected);
        assert_eq!(
            detail.steps.rows[0]
                .outcome
                .as_ref()
                .expect("actual recorded disposition")
                .disposition,
            disposition
        );
        assert_eq!(
            detail.steps.rows[0].requires_reconciliation,
            disposition.requires_reconciliation()
        );
    }
}

#[test]
fn v7_review_seals_keep_legacy_unsealed_and_compare_exact_current_material() {
    use crate::{
        DryRunRequest, InventoryCoverage, InventoryCoverageStatus, InventoryObservationToken,
        InventorySource, PlanVersion, SidebarPreference, codec::encode,
    };
    use rusqlite::{Connection, params};
    let dir = fixture();
    let path = dir.path().join("state.sqlite3");
    let mut app = application();
    app.identity = IdentityKey::Arp {
        hive: RegistryHive::Machine,
        view: RegistryView::View64,
        key: WindowsText::new(
            r"Software\Microsoft\Windows\CurrentVersion\Uninstall\ReviewFixture"
                .encode_utf16()
                .collect(),
        )
        .expect("key"),
    };
    app.observed_at = time(1000);
    app.name = "Synthetic review application".into();
    let scan = uuid::Uuid::new_v4();
    let coverage = vec![InventoryCoverage {
        source: InventorySource::ArpMachine64,
        status: InventoryCoverageStatus::Complete,
        observed: 1,
        emitted: 1,
        skipped: 0,
        issue_count: 0,
    }];
    let legacy_plan = Plan::new(
        PlanId::new(),
        PlanRevision::new(1).expect("revision"),
        app.id,
        app.scope.clone(),
        PlanMode::DryRun,
        time(1100),
        time(301_000),
        vec![
            PlanStep {
                index: 0,
                action: PlanAction::Review,
                target: PlanTarget::Application(app.id),
                preconditions: vec![],
            },
            PlanStep {
                index: 1,
                action: PlanAction::Verify,
                target: PlanTarget::Application(app.id),
                preconditions: vec![],
            },
        ],
    )
    .expect("actual old plan shape");
    let legacy = PlanVersion {
        id: legacy_plan.id(),
        revision: legacy_plan.revision(),
    };
    let raw_identity = encode(&app.identity).expect("identity");
    let raw_coverage = encode(&coverage).expect("coverage");
    {
        let mut connection = Connection::open(&path).expect("isolated fixture");
        schema::configure(&connection).expect("config");
        schema::create_v6_fixture(&mut connection).expect("actual v6");
        connection
            .execute(
                "UPDATE shell_preferences SET sidebar=2,group_mask=3 WHERE singleton=1",
                [],
            )
            .expect("previous shell preference");
        connection
            .execute(
                "INSERT INTO applications(id,record) VALUES(?1,?2)",
                params![app.id.to_string(), encode(&app).expect("app")],
            )
            .expect("app");
        connection
            .execute(
                "INSERT INTO identities(identity,application_id) VALUES(?1,?2)",
                params![&raw_identity, app.id.to_string()],
            )
            .expect("identity");
        connection
            .execute(
                "INSERT INTO scans(id,observed_at,coverage,conflicts) VALUES(?1,1005,?2,0)",
                params![scan.to_string(), &raw_coverage],
            )
            .expect("scan");
        connection.execute("INSERT INTO sources(identity,source,application_id,last_scan,observed_at,msi_registration) VALUES(?1,2,?2,?3,1000,0)",params![&raw_identity,app.id.to_string(),scan.to_string()]).expect("source");
        connection
            .execute(
                "INSERT INTO plans(id,revision,application_id,record) VALUES(?1,1,?2,?3)",
                params![
                    legacy.id.to_string(),
                    app.id.to_string(),
                    encode(&legacy_plan).expect("old plan")
                ],
            )
            .expect("plan");
        connection.execute("INSERT INTO dry_run_reviews(plan_id,revision,scan_id,observed_identity,observed_at) VALUES(?1,1,?2,?3,1000)",params![legacy.id.to_string(),scan.to_string(),&raw_identity]).expect("old binding");
    }
    let mut db = store(&dir).expect("migrate v6");
    assert_eq!(db.schema_version(), schema::SCHEMA_VERSION);
    assert_eq!(
        db.load_shell_preferences().expect("prior shell").sidebar,
        SidebarPreference::Compact
    );
    assert_eq!(
        db.load_plan(legacy.id, legacy.revision)
            .expect("old immutable plan"),
        Some(legacy_plan)
    );
    type SealMarker = (u8, Option<Vec<u8>>, Option<Vec<u8>>, Option<Vec<u8>>);
    let marker:SealMarker=db.connection.query_row(
        "SELECT seal_version,digest,application_digest,observation_digest FROM dry_run_review_seals WHERE plan_id=?1 AND revision=1",[legacy.id.to_string()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)),
    ).expect("explicit unsealed marker");
    assert_eq!(marker, (0, None, None, None));
    let mut request = DryRunRequest {
        observation: InventoryObservationToken(scan),
        application_id: app.id,
        expected_identity: app.identity.clone(),
        expected_scope: app.scope.clone(),
        expected_observed_at: app.observed_at,
        previous: Some(legacy),
    };
    assert!(db.create_dry_run_plan_at(&request, time(1200)).is_err());
    request.previous = None;
    let first = db
        .create_dry_run_plan_at(&request, time(1200))
        .expect("new family with actual seal");
    let version = PlanVersion {
        id: first.plan.id(),
        revision: first.plan.revision(),
    };
    assert_eq!(first.seal.version(), 1);
    db.verify_dry_run_seal_at(&request, version, first.seal, time(1201))
        .expect("real comparison");
    assert!(
        db.verify_dry_run_seal_at(&request, legacy, first.seal, time(1201))
            .is_err()
    );
    let sizes:(i64,i64,i64)=db.connection.query_row("SELECT length(digest),length(application_digest),length(observation_digest) FROM dry_run_review_seals WHERE plan_id=?1 AND revision=1",[version.id.to_string()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).expect("only fingerprints");
    assert_eq!(sizes, (32, 32, 32));
    let raw_plan: Vec<u8> = db
        .connection
        .query_row(
            "SELECT record FROM plans WHERE id=?1 AND revision=1",
            [version.id.to_string()],
            |r| r.get(0),
        )
        .expect("exact bytes");
    let mut changed_plan = raw_plan.clone();
    changed_plan.push(b' ');
    db.connection
        .execute(
            "UPDATE plans SET record=?2 WHERE id=?1 AND revision=1",
            params![version.id.to_string(), changed_plan],
        )
        .expect("fixture semantically equivalent bytes");
    assert!(db.load_plan(version.id, version.revision).is_err());
    assert!(
        db.verify_dry_run_seal_at(&request, version, first.seal, time(1202))
            .is_err()
    );
    db.connection
        .execute(
            "UPDATE plans SET record=?2 WHERE id=?1 AND revision=1",
            params![version.id.to_string(), &raw_plan],
        )
        .expect("restore fixture bytes");
    // Same typed app identity/observed_at cannot hide changed report material.
    let mut altered = app.clone();
    altered.name = "Different report material".into();
    db.put_application(&altered).expect("synthetic changed app");
    assert!(
        db.verify_dry_run_seal_at(&request, version, first.seal, time(1202))
            .is_err()
    );
    db.put_application(&app).expect("restore app");
    let mut altered_coverage = raw_coverage.clone();
    altered_coverage.push(b' ');
    db.connection
        .execute(
            "UPDATE scans SET coverage=?2 WHERE id=?1",
            params![scan.to_string(), altered_coverage],
        )
        .expect("fixture exact coverage bytes changed");
    assert!(
        db.verify_dry_run_seal_at(&request, version, first.seal, time(1202))
            .is_err()
    );
    db.connection
        .execute(
            "UPDATE scans SET coverage=?2 WHERE id=?1",
            params![scan.to_string(), &raw_coverage],
        )
        .expect("restore exact coverage");
    db.connection
        .execute(
            "UPDATE sources SET msi_registration=1 WHERE identity=?1",
            [&raw_identity],
        )
        .expect("fixture source claim changed");
    assert!(
        db.verify_dry_run_seal_at(&request, version, first.seal, time(1202))
            .is_err()
    );
    db.connection
        .execute(
            "UPDATE sources SET msi_registration=0 WHERE identity=?1",
            [&raw_identity],
        )
        .expect("restore source");
    let mut changed_key = raw_identity.clone();
    changed_key.push(b' ');
    db.connection
        .execute(
            "UPDATE dry_run_reviews SET observed_identity=?2 WHERE plan_id=?1 AND revision=1",
            params![version.id.to_string(), changed_key],
        )
        .expect("fixture binding changed");
    assert!(db.load_plan(version.id, version.revision).is_err());
    db.connection
        .execute(
            "UPDATE dry_run_reviews SET observed_identity=?2 WHERE plan_id=?1 AND revision=1",
            params![version.id.to_string(), &raw_identity],
        )
        .expect("restore binding");
    db.verify_dry_run_seal_at(&request, version, first.seal, time(1203))
        .expect("restored exact comparison");
    request.previous = Some(version);
    let next = db
        .create_dry_run_plan_at(&request, time(1300))
        .expect("new compared revision");
    let current = PlanVersion {
        id: next.plan.id(),
        revision: next.plan.revision(),
    };
    assert_ne!(next.seal, first.seal);
    assert!(
        db.verify_dry_run_seal_at(&request, version, first.seal, time(1301))
            .is_err()
    );
    assert!(
        db.verify_dry_run_seal_at(&request, current, first.seal, time(1301))
            .is_err()
    );
    db.verify_dry_run_seal_at(&request, current, next.seal, time(1301))
        .expect("new revision");
    // Re-create the exact prior branded v7 schema in this disposable fixture,
    // preserving real v7 review bytes; only the empty new evidence tables are
    // removed. Reopen exercises actual v7→v8 additive migration.
    drop(db);
    {
        let connection = Connection::open(&path).expect("isolated v7 fixture");
        schema::configure(&connection).expect("fixture config");
        connection
            .execute_batch(
                "DROP TABLE manual_snapshot_sessions; DROP TABLE quarantine_copy_attempts; DROP TABLE package_removal_attempts; DROP TABLE package_operation_applications; DROP TABLE standard_uninstall_attempts; DROP TABLE package_family_data_reports; DROP TABLE package_dependency_reports; DROP TABLE package_entries; DROP TABLE package_identities; DROP TABLE package_catalog_state; DROP TABLE quarantine_registry_events; DROP TABLE quarantine_file_events; DROP TABLE quarantine_events; DROP TABLE quarantine_receipts; DROP TABLE quarantine_manifests; DROP TABLE quarantine_preferences; DROP TABLE portable_entries; DROP TABLE evidence_msi_service_relations; DROP TABLE evidence_msi_service_nodes; DROP TABLE evidence_msi_service_scan_modes; DROP TABLE evidence_rule_evaluations; DROP TABLE evidence_rule_scan_modes; DROP TABLE rule_changes; DROP TABLE rule_active; DROP TABLE rule_revisions; DROP TABLE rules; DROP TABLE rule_catalog_state; DROP TABLE evidence_msi_registry_relations; DROP TABLE evidence_msi_registry_nodes; DROP TABLE evidence_msi_registry_scan_modes; DROP TABLE evidence_msi_clients; DROP TABLE evidence_msi_components; DROP TABLE evidence_msi_scan_modes; DROP TABLE evidence_file_object_provenance; DROP TABLE evidence_file_origin_coverage; DROP TABLE evidence_file_scan_modes;
             DROP TABLE evidence_object_origins;
             DROP TABLE evidence_origin_coverage; DROP TABLE evidence_scan_modes;
             DROP INDEX evidence_scan_history;
             DROP TABLE evidence_dependencies; DROP TABLE evidence_facts;
             DROP TABLE evidence_objects; DROP TABLE evidence_scans;
             PRAGMA user_version=7;",
            )
            .expect("construct v7 fixture");
    }
    let mut db = store(&dir).expect("migrate v7 with real sealed review");
    assert_eq!(db.schema_version(), schema::SCHEMA_VERSION);
    db.verify_dry_run_seal_at(&request, current, next.seal, time(1301))
        .expect("v7 seal preserved");
    use rustyclear_domain::{
        Candidate, CandidateId, Confidence, DataCategory, EvidenceCoverage, EvidenceCoverageStatus,
        EvidenceExecutableHint, EvidenceFactReason, EvidenceFileOrigin, EvidenceFileOriginCoverage,
        EvidenceFileScope, EvidenceGraphRow, EvidenceObjectKind, EvidenceOrigin,
        EvidenceOriginCoverage, EvidenceOriginReason, EvidenceOwnerEdge, EvidenceRelationship,
        EvidenceScanMode, EvidenceScanResult, EvidenceShortcutHint, EvidenceShortcutProof,
        EvidenceShortcutSource, EvidenceSourceKind, EvidenceValueRead, FileIdentity, ObjectId,
        ObjectLocation, ObjectRef, ObjectSnapshot, Ownership, RegistryLinkProof, RegistryValueName,
        RestoreCapability,
    };
    let mut scan_request = request.clone();
    scan_request.previous = Some(current);
    let prepare = crate::EvidencePrepareRequest {
        msi_service_scope: rustyclear_domain::EvidenceMsiServiceScope::NotRequested,
        msi_registry_scope: rustyclear_domain::EvidenceMsiRegistryScope::NotRequested,
        msi_scope: rustyclear_domain::EvidenceMsiScope::NotRequested,
        msi_selected: None,
        review: scan_request,
        version: current,
        mode: EvidenceScanMode::Quick,
        file_scope: EvidenceFileScope::InstallTreeOnly,
        executable_hint: None,
        shortcut_hints: vec![],
        shortcut_hints_limited: false,
        declared_install_location: None,
        competing_roots: vec![],
    };
    let anchor = db
        .prepare_evidence_scan_at(&prepare, time(1301))
        .expect("current exact read-only anchor");
    let IdentityKey::Arp { hive, view, key } = &app.identity else {
        panic!("fixture ARP");
    };
    let key_location = ObjectLocation::RegistryKey {
        hive: hive.clone(),
        view: *view,
        key: key.clone(),
    };
    let value_location = ObjectLocation::RegistryValue {
        hive: hive.clone(),
        view: *view,
        key: key.clone(),
        value: RegistryValueName::Default,
        value_type: 0x7fff,
    };
    let row = |location, kind, size| EvidenceGraphRow {
        candidate: Candidate {
            id: CandidateId::new(),
            object: ObjectRef {
                id: ObjectId::new(),
                location,
                snapshot: ObjectSnapshot {
                    observed_at: time(1302),
                    logical_bytes: size,
                    allocated_bytes: None,
                    content_sha256: None,
                },
            },
            evidence: vec![
                EvidenceFactReason::ExactRegistration.fact(time(1302)),
                EvidenceFactReason::UnverifiedProtection.fact(time(1302)),
                EvidenceFactReason::UnverifiedOwnership.fact(time(1302)),
            ],
            confidence: Confidence::new(82).expect("score"),
            ownership: Ownership::Unknown,
            protection: Protection::Unknown,
            category: DataCategory::Unknown,
            size_bytes: size,
            restore: RestoreCapability::Unknown,
        },
        kind,
        source: EvidenceSourceKind::Registration,
        link_count: None,
        owners: vec![EvidenceOwnerEdge {
            application_id: app.id,
            relationship: EvidenceRelationship::Declared,
        }],
        origins: vec![EvidenceOrigin::ExactRegistration],
        registry_proof: Some(RegistryLinkProof::SelectedRegistration),
        value_read: (kind == EvidenceObjectKind::RegistryValue)
            .then_some(EvidenceValueRead::MetadataOnly),
        file_origin: None,
        shortcut_proof: None,
    };
    let unselected_file = |origin, reason| EvidenceFileOriginCoverage {
        origin,
        status: EvidenceCoverageStatus::NotRun,
        reason,
        observed: 0,
        emitted: 0,
        skipped: 0,
        issues: 0,
        link_reads: 0,
        link_bytes_read: 0,
    };
    let mut evidence = EvidenceScanResult {
        msi_service_scope: rustyclear_domain::EvidenceMsiServiceScope::NotRequested,
        msi_services: None,
        msi_registry_scope: rustyclear_domain::EvidenceMsiRegistryScope::NotRequested,
        msi_registry: None,
        msi_scope: rustyclear_domain::EvidenceMsiScope::NotRequested,
        msi: None,
        id: anchor.id(),
        application_id: app.id,
        mode: EvidenceScanMode::Quick,
        file_scope: EvidenceFileScope::InstallTreeOnly,
        started_at: time(1301),
        finished_at: time(1303),
        coverage: vec![
            EvidenceCoverage {
                source: EvidenceSourceKind::InstallTree,
                status: EvidenceCoverageStatus::NotRun,
                observed: 0,
                emitted: 0,
                skipped: 0,
                issues: 0,
            },
            EvidenceCoverage {
                source: EvidenceSourceKind::Registration,
                status: EvidenceCoverageStatus::Complete,
                observed: 2,
                emitted: 2,
                skipped: 0,
                issues: 0,
            },
        ],
        origin_coverage: vec![
            EvidenceOriginCoverage {
                origin: EvidenceOrigin::InstallTree,
                status: EvidenceCoverageStatus::NotRun,
                reason: EvidenceOriginReason::ScopeUnavailable,
                observed: 0,
                emitted: 0,
                skipped: 0,
                issues: 0,
                raw_value_reads: 0,
                raw_bytes_read: 0,
            },
            EvidenceOriginCoverage {
                origin: EvidenceOrigin::ExactRegistration,
                status: EvidenceCoverageStatus::Complete,
                reason: EvidenceOriginReason::Completed,
                observed: 2,
                emitted: 2,
                skipped: 0,
                issues: 0,
                raw_value_reads: 0,
                raw_bytes_read: 0,
            },
        ],
        file_origin_coverage: vec![unselected_file(
            EvidenceFileOrigin::StandardInstallRoot,
            EvidenceOriginReason::ScopeUnavailable,
        )],
        rows: vec![
            row(key_location.clone(), EvidenceObjectKind::RegistryKey, None),
            row(value_location, EvidenceObjectKind::RegistryValue, Some(12)),
        ],
    };
    let original = evidence.rows[0].candidate.object.location.clone();
    evidence.rows[0].candidate.object.location = ObjectLocation::RegistryKey {
        hive: hive.clone(),
        view: RegistryView::View32,
        key: key.clone(),
    };
    assert!(
        db.commit_evidence_scan_at(&anchor, &evidence, time(1304))
            .is_err()
    );
    evidence.rows[0].candidate.object.location = original;
    evidence.coverage[1].status = EvidenceCoverageStatus::Cancelled;
    assert!(
        db.commit_evidence_scan_at(&anchor, &evidence, time(1304))
            .is_err()
    );
    evidence.coverage[1].status = EvidenceCoverageStatus::Complete;
    assert!(matches!(
        db.commit_evidence_scan_cancelled_at(&anchor, &evidence, time(1304)),
        Err(StorageError::EvidenceCancelled)
    ));
    assert_eq!(
        db.commit_evidence_scan_at(&anchor, &evidence, time(1304))
            .expect("actual graph metadata transaction"),
        evidence.id
    );
    assert!(
        db.commit_evidence_scan_at(&anchor, &evidence, time(1304))
            .is_err()
    );
    let first_page = db
        .evidence_scan_page(evidence.id, 0, 1)
        .expect("first immutable graph page");
    assert_eq!(first_page.header.row_count, 2);
    assert_eq!(first_page.next, Some(1));
    assert_eq!(first_page.rows[0].candidate.object.location, key_location);
    let next_page = db.evidence_scan_page(evidence.id, 1, 1).expect("next page");
    assert_eq!(next_page.next, None);
    assert_eq!(
        next_page.rows[0].candidate.object.snapshot.logical_bytes,
        Some(12)
    );
    assert_eq!(next_page.rows[0].candidate.ownership, Ownership::Unknown);
    assert!(db.evidence_scan_page(evidence.id, 3, 1).is_err());
    assert!(db.evidence_scan_page(evidence.id, 0, 101).is_err());
    assert!(db.snapshot().expect("metadata only").history.is_empty());
    let stored_evidence = evidence.id;
    assert_eq!(first_page.header.mode, Some(EvidenceScanMode::Quick));
    assert_eq!(
        first_page.rows[0].origins,
        vec![EvidenceOrigin::ExactRegistration]
    );
    // Create an exact v8 fixture with genuine stored graph records by removing
    // only v9 sidecars from this disposable database; v9 migration must not
    // fabricate source/proof attribution for its prior rows.
    drop(db);
    {
        let connection = Connection::open(&path).expect("isolated v8 fixture");
        schema::configure(&connection).expect("fixture config");
        connection.execute_batch("DROP TABLE manual_snapshot_sessions; DROP TABLE quarantine_copy_attempts; DROP TABLE package_removal_attempts; DROP TABLE package_operation_applications; DROP TABLE standard_uninstall_attempts; DROP TABLE package_family_data_reports; DROP TABLE package_dependency_reports; DROP TABLE package_entries; DROP TABLE package_identities; DROP TABLE package_catalog_state; DROP TABLE quarantine_registry_events; DROP TABLE quarantine_file_events; DROP TABLE quarantine_events; DROP TABLE quarantine_receipts; DROP TABLE quarantine_manifests; DROP TABLE quarantine_preferences; DROP TABLE portable_entries; DROP TABLE evidence_msi_service_relations; DROP TABLE evidence_msi_service_nodes; DROP TABLE evidence_msi_service_scan_modes; DROP TABLE evidence_rule_evaluations; DROP TABLE evidence_rule_scan_modes; DROP TABLE rule_changes; DROP TABLE rule_active; DROP TABLE rule_revisions; DROP TABLE rules; DROP TABLE rule_catalog_state; DROP TABLE evidence_msi_registry_relations; DROP TABLE evidence_msi_registry_nodes; DROP TABLE evidence_msi_registry_scan_modes; DROP TABLE evidence_msi_clients; DROP TABLE evidence_msi_components; DROP TABLE evidence_msi_scan_modes; DROP TABLE evidence_file_object_provenance; DROP TABLE evidence_file_origin_coverage; DROP TABLE evidence_file_scan_modes; DROP TABLE evidence_object_origins; DROP TABLE evidence_origin_coverage; DROP TABLE evidence_scan_modes; PRAGMA user_version=8;").expect("construct v8 fixture");
    }
    let mut db = store(&dir).expect("migrate v8 with real graph");
    let legacy_graph = db
        .evidence_scan_page(stored_evidence, 0, 2)
        .expect("legacy broad-only graph");
    assert_eq!(legacy_graph.header.mode, None);
    assert!(legacy_graph.header.origin_coverage.is_empty());
    assert!(legacy_graph.rows.iter().all(|row| row.origins.is_empty()
        && row.registry_proof.is_none()
        && row.value_read.is_none()));

    // Expanded C1 exact App Paths graph fixture; no real EXE or registry read.
    // The F03 typed source summary is produced by its actual safe serializer,
    // with an in-memory synthetic path+FileID hint (not persisted as raw).
    let wide =
        |value: &str| WindowsText::new(value.encode_utf16().collect()).expect("fixture text");
    let root = wide(r"C:\Program Files\Fixture");
    let observed_shortcut = EvidenceShortcutHint {
        source: EvidenceShortcutSource::DesktopCommon,
        path: wide(r"C:\Users\Public\Desktop\Fixture.lnk"),
        identity: FileIdentity {
            volume_serial: 1,
            file_id: [3; 16],
        },
        logical_bytes: 32,
        last_write: 456,
    };
    let executable = EvidenceExecutableHint {
        path: wide(r"C:\Program Files\Fixture\fixture.exe"),
        identity: FileIdentity {
            volume_serial: 1,
            file_id: [2; 16],
        },
    };
    use crate::{
        ArchitectureOrigin, EmbeddedSignatureState, ExecutableOrigin, InventoryDetails,
        ObservedExecutable, RegistrationField, RegistrationFieldValue, RegistrationMetadata,
        RegistrationState,
    };
    let details = InventoryDetails {
        registrations: vec![RegistrationMetadata {
            source: InventorySource::ArpMachine64,
            identity: app.identity.clone(),
            fields: RegistrationField::ALL
                .into_iter()
                .map(|field| RegistrationFieldValue {
                    field,
                    state: RegistrationState::Missing,
                })
                .collect(),
        }],
        architecture_origin: Some(ArchitectureOrigin::VerifiedExecutablePe),
        executable: Some(ObservedExecutable {
            path: executable.path.clone(),
            identity: executable.identity,
            architecture: Architecture::X64,
            signature: SignatureStatus::Unknown,
            embedded_signature: EmbeddedSignatureState::Unknown,
            version: None,
            source: ExecutableOrigin::AppPathsMachine,
            shortcuts: vec![observed_shortcut.clone()],
            shortcut_hints_limited: false,
        }),
        ..Default::default()
    };
    let summary = crate::inventory::fixture_registration_summary(
        &details,
        InventorySource::ArpMachine64,
        &app.identity,
    )
    .expect("actual F03 safe summary");
    db.connection
        .execute(
            "INSERT INTO source_metadata(identity,source,last_scan,record) VALUES(?1,2,?2,?3)",
            params![&raw_identity, scan.to_string(), summary],
        )
        .expect("synthetic current metadata");
    let expanded = crate::EvidencePrepareRequest {
        msi_service_scope: rustyclear_domain::EvidenceMsiServiceScope::NotRequested,
        msi_registry_scope: rustyclear_domain::EvidenceMsiRegistryScope::NotRequested,
        msi_scope: rustyclear_domain::EvidenceMsiScope::NotRequested,
        msi_selected: None,
        review: request.clone(),
        version: current,
        mode: EvidenceScanMode::ExpandedRegistry,
        file_scope: EvidenceFileScope::InstallTreeOnly,
        executable_hint: Some(executable.clone()),
        shortcut_hints: vec![],
        shortcut_hints_limited: false,
        declared_install_location: Some(root.clone()),
        competing_roots: vec![],
    };
    let mut expanded = expanded;
    expanded.review.previous = Some(current);
    let linked_anchor = db
        .prepare_evidence_scan_at(&expanded, time(1304))
        .expect("expanded exact current scope");
    assert!(linked_anchor.scope().executable_hint.is_some());
    let app_paths_key = crate::evidence_app_paths_key(&executable).expect("expected linked key");
    let linked_row = |kind, location, size| {
        let mut row = row(location, kind, size);
        row.candidate.object.snapshot.observed_at = time(1305);
        row.candidate.confidence = Confidence::new(78).expect("score");
        row.candidate.evidence = vec![
            EvidenceFactReason::ExactExecutableRegistryReference.fact(time(1305)),
            EvidenceFactReason::UnverifiedProtection.fact(time(1305)),
            EvidenceFactReason::UnverifiedOwnership.fact(time(1305)),
        ];
        row.owners[0].relationship = EvidenceRelationship::Inferred;
        row.origins = vec![EvidenceOrigin::AppPaths];
        row.registry_proof = Some(RegistryLinkProof::ExactExecutableReference);
        row.value_read = (kind == EvidenceObjectKind::RegistryValue)
            .then_some(EvidenceValueRead::RawBytesValidated);
        row
    };
    let key_row = linked_row(
        EvidenceObjectKind::RegistryKey,
        ObjectLocation::RegistryKey {
            hive: RegistryHive::Machine,
            view: RegistryView::Shared,
            key: app_paths_key.clone(),
        },
        None,
    );
    let value_row = linked_row(
        EvidenceObjectKind::RegistryValue,
        ObjectLocation::RegistryValue {
            hive: RegistryHive::Machine,
            view: RegistryView::Shared,
            key: app_paths_key.clone(),
            value: RegistryValueName::Default,
            value_type: 1,
        },
        Some(64),
    );
    let mut linked = EvidenceScanResult {
        msi_service_scope: rustyclear_domain::EvidenceMsiServiceScope::NotRequested,
        msi_services: None,
        msi_registry_scope: rustyclear_domain::EvidenceMsiRegistryScope::NotRequested,
        msi_registry: None,
        msi_scope: rustyclear_domain::EvidenceMsiScope::NotRequested,
        msi: None,
        id: linked_anchor.id(),
        application_id: app.id,
        mode: EvidenceScanMode::ExpandedRegistry,
        file_scope: EvidenceFileScope::InstallTreeOnly,
        started_at: time(1304),
        finished_at: time(1306),
        coverage: vec![
            EvidenceCoverage {
                source: EvidenceSourceKind::InstallTree,
                status: EvidenceCoverageStatus::NotRun,
                observed: 0,
                emitted: 0,
                skipped: 0,
                issues: 0,
            },
            EvidenceCoverage {
                source: EvidenceSourceKind::Registration,
                status: EvidenceCoverageStatus::Partial,
                observed: 2,
                emitted: 2,
                skipped: 0,
                issues: 0,
            },
        ],
        origin_coverage: EvidenceScanMode::ExpandedRegistry
            .origins()
            .iter()
            .map(|origin| {
                let (status, reason, count, reads, bytes) = match origin {
                    EvidenceOrigin::AppPaths => (
                        EvidenceCoverageStatus::Complete,
                        EvidenceOriginReason::Completed,
                        2,
                        2,
                        128,
                    ),
                    EvidenceOrigin::InstallTree => (
                        EvidenceCoverageStatus::NotRun,
                        EvidenceOriginReason::ScopeUnavailable,
                        0,
                        0,
                        0,
                    ),
                    EvidenceOrigin::Environment => (
                        EvidenceCoverageStatus::NotRun,
                        EvidenceOriginReason::NotRequested,
                        0,
                        0,
                        0,
                    ),
                    _ => (
                        EvidenceCoverageStatus::Unavailable,
                        EvidenceOriginReason::NoExactAnchor,
                        0,
                        0,
                        0,
                    ),
                };
                EvidenceOriginCoverage {
                    origin: *origin,
                    status,
                    reason,
                    observed: count,
                    emitted: count,
                    skipped: 0,
                    issues: 0,
                    raw_value_reads: reads,
                    raw_bytes_read: bytes,
                }
            })
            .collect(),
        file_origin_coverage: vec![unselected_file(
            EvidenceFileOrigin::StandardInstallRoot,
            EvidenceOriginReason::ScopeUnavailable,
        )],
        rows: vec![key_row, value_row],
    };
    let mut empty_proof = linked.origin_coverage[2];
    empty_proof.observed = 0;
    empty_proof.emitted = 0;
    empty_proof.raw_value_reads = 0;
    empty_proof.raw_bytes_read = 0;
    assert!(
        rustyclear_domain::validate_app_paths_pair(&[], &empty_proof, Some(&app.scope)).is_err()
    );
    let not_run = EvidenceOriginCoverage {
        status: EvidenceCoverageStatus::NotRun,
        reason: EvidenceOriginReason::NotRequested,
        ..empty_proof
    };
    let empty_group = EvidenceCoverage {
        source: EvidenceSourceKind::Registration,
        status: EvidenceCoverageStatus::Complete,
        observed: 0,
        emitted: 0,
        skipped: 0,
        issues: 0,
    };
    assert!(empty_group.validate_origin_rollup(&[not_run]).is_err());
    linked.coverage[1].status = EvidenceCoverageStatus::Complete;
    assert!(
        db.commit_evidence_scan_at(&linked_anchor, &linked, time(1307))
            .is_err()
    );
    linked.coverage[1].status = EvidenceCoverageStatus::Partial;
    linked.origin_coverage[2].raw_value_reads = 1;
    linked.origin_coverage[2].raw_bytes_read = 64;
    assert!(
        db.commit_evidence_scan_at(&linked_anchor, &linked, time(1307))
            .is_err()
    );
    linked.origin_coverage[2].raw_value_reads = 2;
    linked.origin_coverage[2].raw_bytes_read = 128;
    let original = linked.rows[0].candidate.object.location.clone();
    linked.rows[0].candidate.object.location = ObjectLocation::RegistryKey {
        hive: RegistryHive::Machine,
        view: RegistryView::View32,
        key: app_paths_key.clone(),
    };
    assert!(
        db.commit_evidence_scan_at(&linked_anchor, &linked, time(1307))
            .is_err()
    );
    linked.rows[0].candidate.object.location = original;
    assert_eq!(
        db.commit_evidence_scan_at(&linked_anchor, &linked, time(1307))
            .expect("exact v9 origin graph"),
        linked.id
    );
    let page = db
        .evidence_scan_page(linked.id, 0, 2)
        .expect("actual v9 linked origins");
    assert_eq!(page.header.mode, Some(EvidenceScanMode::ExpandedRegistry));
    assert_eq!(page.header.origin_coverage.len(), 13);
    assert_eq!(
        page.rows[1].value_read,
        Some(EvidenceValueRead::RawBytesValidated)
    );
    assert_eq!(page.rows[1].candidate.ownership, Ownership::Unknown);
    assert_eq!(
        page.rows[1].registry_proof,
        Some(RegistryLinkProof::ExactExecutableReference)
    );
    let linked_evidence = linked.id;
    // Current C2 file evidence: first create valid v9-compatible selected-root
    // metadata, then remove only v10 sidecars in the disposable fixture to
    // exercise actual v9→v10 broad-only legacy preservation.
    let standard_prepare = crate::EvidencePrepareRequest {
        msi_service_scope: rustyclear_domain::EvidenceMsiServiceScope::NotRequested,
        msi_registry_scope: rustyclear_domain::EvidenceMsiRegistryScope::NotRequested,
        msi_scope: rustyclear_domain::EvidenceMsiScope::NotRequested,
        msi_selected: None,
        review: expanded.review.clone(),
        version: current,
        mode: EvidenceScanMode::Quick,
        file_scope: EvidenceFileScope::InstallTreeOnly,
        executable_hint: None,
        shortcut_hints: vec![],
        shortcut_hints_limited: false,
        declared_install_location: Some(root.clone()),
        competing_roots: vec![],
    };
    let standard_anchor = db
        .prepare_evidence_scan_at(&standard_prepare, time(1308))
        .expect("standard file scope");
    let file_row = |path: WindowsText,
                    id: FileIdentity,
                    bytes: u64,
                    origin: EvidenceFileOrigin,
                    proof: Option<EvidenceShortcutProof>| {
        let at = time(1309);
        let reason = if origin == EvidenceFileOrigin::DirectShortcut {
            EvidenceFactReason::ExactShortcutReference
        } else {
            EvidenceFactReason::DeclaredInstallRoot
        };
        EvidenceGraphRow {
            candidate: Candidate {
                id: CandidateId::new(),
                object: ObjectRef {
                    id: ObjectId::new(),
                    location: ObjectLocation::File {
                        path,
                        identity: Some(id),
                        owner_sid: None,
                    },
                    snapshot: ObjectSnapshot {
                        observed_at: at,
                        logical_bytes: Some(bytes),
                        allocated_bytes: Some(4096),
                        content_sha256: None,
                    },
                },
                evidence: vec![
                    reason.fact(at),
                    EvidenceFactReason::PhysicalFileId.fact(at),
                    EvidenceFactReason::UnverifiedProtection.fact(at),
                    EvidenceFactReason::UnverifiedOwnership.fact(at),
                ],
                confidence: Confidence::new(72).expect("score"),
                ownership: Ownership::Unknown,
                protection: Protection::Unknown,
                category: DataCategory::Unknown,
                size_bytes: Some(bytes),
                restore: RestoreCapability::Unknown,
            },
            kind: EvidenceObjectKind::File,
            source: EvidenceSourceKind::InstallTree,
            link_count: Some(1),
            owners: vec![EvidenceOwnerEdge {
                application_id: app.id,
                relationship: EvidenceRelationship::Inferred,
            }],
            origins: vec![EvidenceOrigin::InstallTree],
            registry_proof: None,
            value_read: None,
            file_origin: Some(origin),
            shortcut_proof: proof,
        }
    };
    let root_row = || {
        let mut row = file_row(
            root.clone(),
            FileIdentity {
                volume_serial: 1,
                file_id: [4; 16],
            },
            0,
            EvidenceFileOrigin::StandardInstallRoot,
            None,
        );
        row.kind = EvidenceObjectKind::Directory;
        row.candidate.object.snapshot.logical_bytes = None;
        row.candidate.object.snapshot.allocated_bytes = None;
        row.candidate.size_bytes = None;
        row.candidate.confidence = Confidence::new(59).expect("context score");
        row.candidate
            .evidence
            .push(EvidenceFactReason::DirectoryContext.fact(time(1309)));
        row
    };
    let file_result = |anchor: &crate::EvidenceScanAnchor,
                       scope: EvidenceFileScope,
                       rows: Vec<EvidenceGraphRow>,
                       sources: Vec<EvidenceFileOriginCoverage>| {
        let count = rows.len() as u32;
        EvidenceScanResult {
            msi_service_scope: rustyclear_domain::EvidenceMsiServiceScope::NotRequested,
            msi_services: None,
            msi_registry_scope: rustyclear_domain::EvidenceMsiRegistryScope::NotRequested,
            msi_registry: None,
            msi_scope: rustyclear_domain::EvidenceMsiScope::NotRequested,
            msi: None,
            id: anchor.id(),
            application_id: app.id,
            mode: EvidenceScanMode::Quick,
            file_scope: scope,
            started_at: time(1308),
            finished_at: time(1310),
            coverage: vec![
                EvidenceCoverage {
                    source: EvidenceSourceKind::InstallTree,
                    status: EvidenceCoverageStatus::Complete,
                    observed: count,
                    emitted: count,
                    skipped: 0,
                    issues: 0,
                },
                EvidenceCoverage {
                    source: EvidenceSourceKind::Registration,
                    status: EvidenceCoverageStatus::NotRun,
                    observed: 0,
                    emitted: 0,
                    skipped: 0,
                    issues: 0,
                },
            ],
            origin_coverage: vec![
                EvidenceOriginCoverage {
                    origin: EvidenceOrigin::InstallTree,
                    status: EvidenceCoverageStatus::Complete,
                    reason: EvidenceOriginReason::Completed,
                    observed: count,
                    emitted: count,
                    skipped: 0,
                    issues: 0,
                    raw_value_reads: 0,
                    raw_bytes_read: 0,
                },
                EvidenceOriginCoverage {
                    origin: EvidenceOrigin::ExactRegistration,
                    status: EvidenceCoverageStatus::NotRun,
                    reason: EvidenceOriginReason::ScopeUnavailable,
                    observed: 0,
                    emitted: 0,
                    skipped: 0,
                    issues: 0,
                    raw_value_reads: 0,
                    raw_bytes_read: 0,
                },
            ],
            file_origin_coverage: sources,
            rows,
        }
    };
    let root_ok = EvidenceFileOriginCoverage {
        origin: EvidenceFileOrigin::StandardInstallRoot,
        status: EvidenceCoverageStatus::Complete,
        reason: EvidenceOriginReason::Completed,
        observed: 1,
        emitted: 1,
        skipped: 0,
        issues: 0,
        link_reads: 0,
        link_bytes_read: 0,
    };
    let standard = file_result(
        &standard_anchor,
        EvidenceFileScope::InstallTreeOnly,
        vec![file_row(
            executable.path.clone(),
            executable.identity,
            64,
            EvidenceFileOrigin::StandardInstallRoot,
            None,
        )],
        vec![root_ok],
    );
    let standard_id = db
        .commit_evidence_scan_at(&standard_anchor, &standard, time(1311))
        .expect("standard actual graph");
    drop(db);
    {
        let connection = Connection::open(&path).expect("isolated v9 fixture");
        schema::configure(&connection).expect("fixture config");
        connection.execute_batch("DROP TABLE manual_snapshot_sessions; DROP TABLE quarantine_copy_attempts; DROP TABLE package_removal_attempts; DROP TABLE package_operation_applications; DROP TABLE standard_uninstall_attempts; DROP TABLE package_family_data_reports; DROP TABLE package_dependency_reports; DROP TABLE package_entries; DROP TABLE package_identities; DROP TABLE package_catalog_state; DROP TABLE quarantine_registry_events; DROP TABLE quarantine_file_events; DROP TABLE quarantine_events; DROP TABLE quarantine_receipts; DROP TABLE quarantine_manifests; DROP TABLE quarantine_preferences; DROP TABLE portable_entries; DROP TABLE evidence_msi_service_relations; DROP TABLE evidence_msi_service_nodes; DROP TABLE evidence_msi_service_scan_modes; DROP TABLE evidence_rule_evaluations; DROP TABLE evidence_rule_scan_modes; DROP TABLE rule_changes; DROP TABLE rule_active; DROP TABLE rule_revisions; DROP TABLE rules; DROP TABLE rule_catalog_state; DROP TABLE evidence_msi_registry_relations; DROP TABLE evidence_msi_registry_nodes; DROP TABLE evidence_msi_registry_scan_modes; DROP TABLE evidence_msi_clients; DROP TABLE evidence_msi_components; DROP TABLE evidence_msi_scan_modes; DROP TABLE evidence_file_object_provenance; DROP TABLE evidence_file_origin_coverage; DROP TABLE evidence_file_scan_modes; PRAGMA user_version=9;").expect("construct v9 file fixture");
    }
    let mut db = store(&dir).expect("migrate v9 graph to v10");
    let legacy_file = db
        .evidence_scan_page(standard_id, 0, 1)
        .expect("legacy file broad provenance");
    assert_eq!(legacy_file.header.file_scope, None);
    assert_eq!(legacy_file.rows[0].file_origin, None);
    assert_eq!(
        legacy_file.rows[0].origins,
        vec![EvidenceOrigin::InstallTree]
    );

    let direct_prepare = crate::EvidencePrepareRequest {
        msi_service_scope: rustyclear_domain::EvidenceMsiServiceScope::NotRequested,
        msi_registry_scope: rustyclear_domain::EvidenceMsiRegistryScope::NotRequested,
        msi_scope: rustyclear_domain::EvidenceMsiScope::NotRequested,
        msi_selected: None,
        review: expanded.review.clone(),
        version: current,
        mode: EvidenceScanMode::Quick,
        file_scope: EvidenceFileScope::ExpandedVerifiedFiles,
        executable_hint: Some(executable.clone()),
        shortcut_hints: vec![observed_shortcut.clone()],
        shortcut_hints_limited: false,
        declared_install_location: Some(root.clone()),
        competing_roots: vec![],
    };
    let direct_anchor = db
        .prepare_evidence_scan_at(&direct_prepare, time(1308))
        .expect("exact current shortcut anchor");
    assert_eq!(direct_anchor.scope().shortcut_hints.len(), 1);
    let proof = EvidenceShortcutProof {
        source: observed_shortcut.source,
        last_write: observed_shortcut.last_write,
        target_identity: executable.identity,
    };
    let direct_coverage = EvidenceFileOriginCoverage {
        origin: EvidenceFileOrigin::DirectShortcut,
        status: EvidenceCoverageStatus::Complete,
        reason: EvidenceOriginReason::Completed,
        observed: 1,
        emitted: 1,
        skipped: 0,
        issues: 0,
        link_reads: 2,
        link_bytes_read: 64,
    };
    let mut direct = file_result(
        &direct_anchor,
        EvidenceFileScope::ExpandedVerifiedFiles,
        vec![
            root_row(),
            file_row(
                observed_shortcut.path.clone(),
                observed_shortcut.identity,
                32,
                EvidenceFileOrigin::DirectShortcut,
                Some(proof),
            ),
        ],
        vec![
            root_ok,
            unselected_file(
                EvidenceFileOrigin::SelectedLocalLowRoot,
                EvidenceOriginReason::NotRequested,
            ),
            unselected_file(
                EvidenceFileOrigin::SelectedProgramDataRoot,
                EvidenceOriginReason::NotRequested,
            ),
            direct_coverage,
        ],
    );
    let mut impossible = direct.file_origin_coverage.clone();
    impossible[0] = unselected_file(
        EvidenceFileOrigin::StandardInstallRoot,
        EvidenceOriginReason::NotRequested,
    );
    let mut broad = direct.origin_coverage[0];
    broad.observed = 1;
    broad.emitted = 1;
    assert!(
        rustyclear_domain::validate_file_origin_rollup(
            EvidenceFileScope::ExpandedVerifiedFiles,
            &impossible,
            &broad
        )
        .is_err()
    );
    let mut wrong_scope = root_ok;
    wrong_scope.origin = EvidenceFileOrigin::SelectedLocalLowRoot;
    assert!(
        rustyclear_domain::validate_file_origin_scope(&ApplicationScope::Machine, &[wrong_scope])
            .is_err()
    );
    let mut unavailable = direct_coverage;
    unavailable.status = EvidenceCoverageStatus::Unavailable;
    unavailable.reason = EvidenceOriginReason::NoExactAnchor;
    assert!(unavailable.validate().is_err());
    let mut invalidated = direct_coverage;
    invalidated.status = EvidenceCoverageStatus::Partial;
    invalidated.reason = EvidenceOriginReason::Invalidated;
    assert!(
        invalidated.validate().is_ok(),
        "transient actual native progress can report previously emitted rows"
    );
    direct.file_origin_coverage[3] = invalidated;
    assert!(
        db.commit_evidence_scan_at(&direct_anchor, &direct, time(1311))
            .is_err()
    );
    direct.file_origin_coverage[3] = direct_coverage;
    direct.file_origin_coverage[3].link_reads = 1;
    direct.file_origin_coverage[3].link_bytes_read = 32;
    assert!(
        db.commit_evidence_scan_at(&direct_anchor, &direct, time(1311))
            .is_err()
    );
    direct.file_origin_coverage[3] = direct_coverage;
    let root_location = direct.rows[0].candidate.object.location.clone();
    direct.rows[0].candidate.object.location = ObjectLocation::File {
        path: wide(r"C:\Program Files\Fixture\Child"),
        identity: Some(FileIdentity {
            volume_serial: 1,
            file_id: [4; 16],
        }),
        owner_sid: None,
    };
    assert!(
        db.commit_evidence_scan_at(&direct_anchor, &direct, time(1311))
            .is_err()
    );
    direct.rows[0].candidate.object.location = root_location;
    let original = direct.rows[1].candidate.object.location.clone();
    direct.rows[1].candidate.object.location = ObjectLocation::File {
        path: wide(r"C:\Users\Public\Desktop\Other.lnk"),
        identity: Some(observed_shortcut.identity),
        owner_sid: None,
    };
    assert!(
        db.commit_evidence_scan_at(&direct_anchor, &direct, time(1311))
            .is_err()
    );
    direct.rows[1].candidate.object.location = original;
    let direct_id = db
        .commit_evidence_scan_at(&direct_anchor, &direct, time(1311))
        .expect("exact v10 direct shortcut graph");
    let current_file = db
        .evidence_scan_page(direct_id, 0, 2)
        .expect("v10 file origins");
    assert_eq!(
        current_file.header.file_scope,
        Some(EvidenceFileScope::ExpandedVerifiedFiles)
    );
    assert_eq!(current_file.rows[1].shortcut_proof, Some(proof));
    assert_eq!(current_file.rows[1].candidate.ownership, Ownership::Unknown);
    assert_eq!(
        current_file.header.msi_scope,
        Some(rustyclear_domain::EvidenceMsiScope::NotRequested)
    );
    // A real v10 graph predates the MSI sidecars. Keep its file/registry
    // history, never invent a component mode or membership on migration.
    drop(db);
    {
        let connection = Connection::open(&path).expect("isolated v10 fixture");
        schema::configure(&connection).expect("fixture config");
        connection.execute_batch("DROP TABLE manual_snapshot_sessions; DROP TABLE quarantine_copy_attempts; DROP TABLE package_removal_attempts; DROP TABLE package_operation_applications; DROP TABLE standard_uninstall_attempts; DROP TABLE package_family_data_reports; DROP TABLE package_dependency_reports; DROP TABLE package_entries; DROP TABLE package_identities; DROP TABLE package_catalog_state; DROP TABLE quarantine_registry_events; DROP TABLE quarantine_file_events; DROP TABLE quarantine_events; DROP TABLE quarantine_receipts; DROP TABLE quarantine_manifests; DROP TABLE quarantine_preferences; DROP TABLE portable_entries; DROP TABLE evidence_msi_service_relations; DROP TABLE evidence_msi_service_nodes; DROP TABLE evidence_msi_service_scan_modes; DROP TABLE evidence_rule_evaluations; DROP TABLE evidence_rule_scan_modes; DROP TABLE rule_changes; DROP TABLE rule_active; DROP TABLE rule_revisions; DROP TABLE rules; DROP TABLE rule_catalog_state; DROP TABLE evidence_msi_registry_relations; DROP TABLE evidence_msi_registry_nodes; DROP TABLE evidence_msi_registry_scan_modes; DROP TABLE evidence_msi_clients; DROP TABLE evidence_msi_components; DROP TABLE evidence_msi_scan_modes; PRAGMA user_version=10;").expect("construct v10 fixture");
    }
    let mut db = store(&dir).expect("migrate v10 graph to v11");
    let old = db
        .evidence_scan_page(direct_id, 0, 2)
        .expect("actual old graph");
    assert_eq!(old.header.msi_scope, None);
    assert!(old.header.msi.is_none());
    assert_eq!(old.rows[1].shortcut_proof, Some(proof));
    // F07 A: actual saved exact current graph binding only. The older shortcut
    // graph has no eligible ordinary EXE proof and its prior chronology is
    // ambiguous; a new synthetic graph contains the retained root and file.
    let provider_graph_anchor = db
        .prepare_evidence_scan_at(&standard_prepare, time(1313))
        .expect("exact same sealed root scope");
    let mut provider_rows = vec![
        root_row(),
        file_row(
            executable.path.clone(),
            executable.identity,
            64,
            EvidenceFileOrigin::StandardInstallRoot,
            None,
        ),
    ];
    let system =
        rustyclear_domain::UserSid::new("S-1-5-18".into()).expect("synthetic privileged owner");
    for row in &mut provider_rows {
        let ObjectLocation::File { owner_sid, .. } = &mut row.candidate.object.location else {
            panic!("fixture file");
        };
        *owner_sid = Some(system.clone());
        row.candidate.object.snapshot.observed_at = time(1313);
        for fact in &mut row.candidate.evidence {
            fact.observed_at = time(1313);
        }
    }
    let matched = provider_rows[1].candidate.object.id;
    let mut root_coverage = root_ok;
    root_coverage.observed = 2;
    root_coverage.emitted = 2;
    let mut provider_graph = file_result(
        &provider_graph_anchor,
        EvidenceFileScope::InstallTreeOnly,
        provider_rows,
        vec![root_coverage],
    );
    provider_graph.started_at = time(1313);
    provider_graph.finished_at = time(1314);
    let provider_graph_id = db
        .commit_evidence_scan_at(&provider_graph_anchor, &provider_graph, time(1315))
        .expect("current actual synthetic ordinary root and EXE");
    let provider_request = crate::UninstallProviderRequest {
        review: standard_prepare.review.clone(),
        version: current,
        scope: crate::UninstallProviderRequestScope::ArpStandard {
            graph_id: provider_graph_id,
            competing_roots: vec![],
        },
    };
    let fixture_owner =
        rustyclear_domain::UserSid::new("S-1-5-21-99".into()).expect("synthetic process owner");
    let no_cancel = std::sync::atomic::AtomicBool::new(false);
    let provider_anchor = db
        .prepare_uninstall_preflight_at(&provider_request, &fixture_owner, time(1316), &no_cancel)
        .expect("current exact read-only provider binding");
    assert_eq!(
        provider_anchor
            .binding()
            .arp
            .as_ref()
            .expect("ARP")
            .files
            .len(),
        1
    );
    let mut old_provider = provider_request.clone();
    old_provider.scope = crate::UninstallProviderRequestScope::ArpStandard {
        graph_id: direct_id,
        competing_roots: vec![],
    };
    assert!(matches!(
        db.prepare_uninstall_preflight_at(&old_provider, &fixture_owner, time(1316), &no_cancel),
        Err(StorageError::UninstallPreflightStale)
    ));
    use rustyclear_domain::{
        UninstallArpObservation, UninstallCommandStatus, UninstallFlagState,
        UninstallProviderNative, UninstallProviderObservation, UninstallProviderStatus,
        UninstallValueMetadata,
    };
    let mut native_provider = UninstallProviderNative {
        owner: Some(fixture_owner.clone()),
        started_at: Some(time(1316)),
        finished_at: Some(time(1317)),
        status: UninstallProviderStatus::Observed,
        observation: Some(UninstallProviderObservation::Arp(UninstallArpObservation {
            system_component: UninstallFlagState::Missing,
            no_remove: UninstallFlagState::False,
            windows_installer: UninstallFlagState::False,
            standard: UninstallValueMetadata::Present {
                registry_type: 1,
                byte_count: 100,
            },
            quiet: UninstallValueMetadata::Missing,
            command: UninstallCommandStatus::MatchedMetadata,
            matched_object: Some(matched),
            arguments_present: Some(true),
            command_reads: 2,
            command_bytes_read: 200,
        })),
        matched_identity: Some(executable.identity),
    };
    let provider_report = db
        .finish_uninstall_preflight_at(
            &provider_anchor,
            &native_provider,
            &fixture_owner,
            time(1318),
            &no_cancel,
        )
        .expect("synthetic exact typed report");
    assert_eq!(provider_report.target, provider_request.target());
    assert_eq!(provider_report.observation, native_provider.observation);
    native_provider.matched_identity = Some(FileIdentity {
        volume_serial: 1,
        file_id: [255; 16],
    });
    assert!(
        db.finish_uninstall_preflight_at(
            &provider_anchor,
            &native_provider,
            &fixture_owner,
            time(1318),
            &no_cancel
        )
        .is_err()
    );
    native_provider.matched_identity = Some(executable.identity);
    let mut empty = provider_anchor.binding().clone();
    empty.arp.as_mut().expect("ARP").files.clear();
    assert!(
        native_provider.validate_for_binding(&empty).is_err(),
        "empty prior witness set cannot certify a match"
    );
    assert!(matches!(
        db.finish_uninstall_preflight_at(
            &provider_anchor,
            &native_provider,
            &fixture_owner,
            time(1318),
            &std::sync::atomic::AtomicBool::new(true)
        ),
        Err(StorageError::UninstallPreflightCancelled)
    ));

    let stale_anchor = db
        .prepare_evidence_scan_at(&prepare, time(1304))
        .expect("prepare before refresh");
    evidence.id = stale_anchor.id();
    evidence.started_at = time(1304);
    evidence.finished_at = time(1305);
    for row in &mut evidence.rows {
        row.candidate.object.snapshot.observed_at = time(1304);
        row.candidate.evidence = vec![
            EvidenceFactReason::ExactRegistration.fact(time(1304)),
            EvidenceFactReason::UnverifiedProtection.fact(time(1304)),
            EvidenceFactReason::UnverifiedOwnership.fact(time(1304)),
        ];
    }

    assert!(
        db.verify_dry_run_seal_at(&request, current, next.seal, time(301_000))
            .is_err()
    );
    db.reconcile_inventory(
        vec![],
        vec![InventoryCoverage {
            source: InventorySource::ArpMachine64,
            status: InventoryCoverageStatus::Partial,
            observed: 0,
            emitted: 0,
            skipped: 0,
            issue_count: 0,
        }],
    )
    .expect("new partial scan");
    assert!(
        db.commit_evidence_scan_at(&stale_anchor, &evidence, time(1306))
            .is_err()
    );
    assert!(
        db.verify_dry_run_seal_at(&request, current, next.seal, time(1301))
            .is_err()
    );
    assert!(
        db.snapshot()
            .expect("no review operations")
            .history
            .is_empty()
    );
    drop(db);
    let db = store(&dir).expect("reopen");
    let page = db
        .evidence_scan_page(stored_evidence, 0, 2)
        .expect("historical graph survives new inventory/reopen");
    assert_eq!(page.rows.len(), 2);
    assert_eq!(page.header.version, current);
    assert_eq!(page.header.mode, None);
    let linked_page = db
        .evidence_scan_page(linked_evidence, 0, 2)
        .expect("expanded graph survives reopen");
    assert_eq!(
        linked_page.header.mode,
        Some(EvidenceScanMode::ExpandedRegistry)
    );
    let direct_page = db
        .evidence_scan_page(direct_id, 0, 2)
        .expect("v10 direct shortcut historical proof");
    assert_eq!(direct_page.rows[1].shortcut_proof, Some(proof));
    // Historical exact immutable bytes still readable; never a current-review claim.
    assert_eq!(
        db.load_plan(current.id, current.revision)
            .expect("historical exact bytes"),
        Some(next.plan)
    );
    db.connection
        .execute(
            "DELETE FROM dry_run_review_seals WHERE plan_id=?1 AND revision=?2",
            params![version.id.to_string(), version.revision.get()],
        )
        .expect("disposable fixture missing unreferenced new sidecar");
    assert!(db.load_plan(version.id, version.revision).is_err());
}

#[test]
fn v11_msi_components_bind_current_primary_and_distinct_registered_clients() {
    use crate::{
        DryRunRequest, InventoryCoverage, InventoryCoverageStatus, InventoryObservationToken,
        InventorySource, PlanVersion, codec::encode,
    };
    use rusqlite::params;
    use rustyclear_domain::*;
    let dir = fixture();
    let mut db = store(&dir).expect("isolated v11");
    let mut selected = application();
    selected.identity = IdentityKey::Msi {
        product_code: uuid::Uuid::new_v4(),
        context: MsiContext::Machine,
    };
    selected.installation_source = InstallationSource::WindowsInstaller;
    selected.installation_type = InstallationType::Msi;
    selected.observed_at = time(1000);
    let mut peer = selected.clone();
    peer.id = ApplicationId::new();
    peer.identity = IdentityKey::Msi {
        product_code: uuid::Uuid::new_v4(),
        context: MsiContext::Machine,
    };
    let scan = uuid::Uuid::new_v4();
    let coverage: Vec<_> = [
        (InventorySource::MsiMachine, 2),
        (InventorySource::MsiUserManaged, 0),
        (InventorySource::MsiUserUnmanaged, 0),
    ]
    .into_iter()
    .map(|(source, count)| InventoryCoverage {
        source,
        status: InventoryCoverageStatus::Complete,
        observed: count,
        emitted: count,
        skipped: 0,
        issue_count: 0,
    })
    .collect();
    db.connection
        .execute(
            "INSERT INTO scans(id,observed_at,coverage,conflicts) VALUES(?1,1005,?2,0)",
            params![scan.to_string(), encode(&coverage).expect("coverage")],
        )
        .expect("fixture scan");
    for app in [&selected, &peer] {
        let raw = encode(&app.identity).expect("identity");
        db.connection
            .execute(
                "INSERT INTO applications(id,record) VALUES(?1,?2)",
                params![app.id.to_string(), encode(app).expect("metadata")],
            )
            .expect("fixture app");
        db.connection
            .execute(
                "INSERT INTO identities(identity,application_id) VALUES(?1,?2)",
                params![&raw, app.id.to_string()],
            )
            .expect("fixture identity");
        db.connection.execute("INSERT INTO sources(identity,source,application_id,last_scan,observed_at,msi_registration) VALUES(?1,5,?2,?3,1000,0)",params![&raw,app.id.to_string(),scan.to_string()]).expect("actual typed MSI source");
    }
    let mut review = DryRunRequest {
        observation: InventoryObservationToken(scan),
        application_id: selected.id,
        expected_identity: selected.identity.clone(),
        expected_scope: selected.scope.clone(),
        expected_observed_at: selected.observed_at,
        previous: None,
    };
    let stored = db
        .create_dry_run_plan_at(&review, time(1100))
        .expect("sealed review");
    let version = PlanVersion {
        id: stored.plan.id(),
        revision: stored.plan.revision(),
    };
    review.previous = Some(version);
    let root = WindowsText::new(r"C:\Program Files\SyntheticMSI".encode_utf16().collect())
        .expect("fixture root");
    let mut request = crate::EvidencePrepareRequest {
        msi_service_scope: rustyclear_domain::EvidenceMsiServiceScope::NotRequested,
        msi_registry_scope: EvidenceMsiRegistryScope::NotRequested,
        review,
        version,
        mode: EvidenceScanMode::Quick,
        file_scope: EvidenceFileScope::InstallTreeOnly,
        msi_scope: EvidenceMsiScope::SelectedProductComponents,
        msi_selected: Some(peer.identity.clone()),
        executable_hint: None,
        shortcut_hints: vec![],
        shortcut_hints_limited: false,
        declared_install_location: Some(root.clone()),
        competing_roots: vec![],
    };
    assert!(
        db.prepare_evidence_scan_at(&request, time(1101)).is_err(),
        "selected peer cannot substitute for consented primary"
    );
    request.msi_selected = Some(selected.identity.clone());
    let anchor = db
        .prepare_evidence_scan_at(&request, time(1101))
        .expect("actual current MSI primary");
    // F07 A: all three repeated exact ERROR_UNKNOWN_PRODUCT samples are an
    // observed negative provider result, never a successful uninstall.
    let provider_request = crate::UninstallProviderRequest {
        review: request.review.clone(),
        version,
        scope: crate::UninstallProviderRequestScope::MsiProductState,
    };
    let owner = UserSid::new("S-1-5-21-99".into()).expect("synthetic current owner");
    let cancel = std::sync::atomic::AtomicBool::new(false);
    let provider_anchor = db
        .prepare_uninstall_preflight_at(&provider_request, &owner, time(1101), &cancel)
        .expect("typed exact current MSI primary");
    let mut provider_native = UninstallProviderNative {
        owner: Some(owner.clone()),
        started_at: Some(time(1101)),
        finished_at: Some(time(1102)),
        status: UninstallProviderStatus::Observed,
        observation: Some(UninstallProviderObservation::Msi(UninstallMsiObservation {
            states: [UninstallMsiState::UnknownProduct; 3],
            api_attempts: 6,
        })),
        matched_identity: None,
    };
    let provider_report = db
        .finish_uninstall_preflight_at(
            &provider_anchor,
            &provider_native,
            &owner,
            time(1103),
            &cancel,
        )
        .expect("exact negative provider report");
    assert_eq!(provider_report.target, provider_request.target());
    let Some(UninstallProviderObservation::Msi(actual)) = provider_report.observation else {
        panic!("typed MSI")
    };
    assert_eq!(
        actual.resolution(EvidenceMsiContext::Machine),
        UninstallMsiResolution::SelectedNotInstalled
    );
    let mut contexts = actual;
    contexts.states[1] = UninstallMsiState::Installed;
    assert_eq!(
        contexts.resolution(EvidenceMsiContext::Machine),
        UninstallMsiResolution::Ambiguous
    );
    contexts.states[1] = UninstallMsiState::AccessDenied;
    assert_eq!(
        contexts.resolution(EvidenceMsiContext::Machine),
        UninstallMsiResolution::Incomplete
    );
    provider_native.observation =
        Some(UninstallProviderObservation::Msi(UninstallMsiObservation {
            states: [UninstallMsiState::Unavailable; 3],
            api_attempts: 6,
        }));
    assert!(
        db.finish_uninstall_preflight_at(
            &provider_anchor,
            &provider_native,
            &owner,
            time(1103),
            &cancel
        )
        .is_err()
    );
    let other_owner = UserSid::new("S-1-5-21-100".into()).expect("different synthetic owner");
    assert!(matches!(
        db.finish_uninstall_preflight_at(
            &provider_anchor,
            &provider_native,
            &other_owner,
            time(1103),
            &cancel
        ),
        Err(StorageError::UninstallPreflightOwnerUnavailable)
    ));

    let binding = anchor.scope().msi_binding.as_ref().expect("MSI binding");
    assert_eq!(binding.known_clients.len(), 1);
    assert_eq!(binding.known_clients[0].application_id, peer.id);
    assert!(!binding.known_clients_limited);
    let at = time(1102);
    let object = ObjectId::new();
    let file = EvidenceGraphRow {
        candidate: Candidate {
            id: CandidateId::new(),
            object: ObjectRef {
                id: object,
                location: ObjectLocation::File {
                    path: WindowsText::new(
                        r"C:\Program Files\SyntheticMSI\fixture.exe"
                            .encode_utf16()
                            .collect(),
                    )
                    .expect("file"),
                    identity: Some(FileIdentity {
                        volume_serial: 1,
                        file_id: [5; 16],
                    }),
                    owner_sid: None,
                },
                snapshot: ObjectSnapshot {
                    observed_at: at,
                    logical_bytes: Some(128),
                    allocated_bytes: Some(4096),
                    content_sha256: None,
                },
            },
            evidence: vec![
                EvidenceFactReason::DeclaredInstallRoot.fact(at),
                EvidenceFactReason::PhysicalFileId.fact(at),
                EvidenceFactReason::UnverifiedProtection.fact(at),
                EvidenceFactReason::UnverifiedOwnership.fact(at),
            ],
            confidence: Confidence::new(72).expect("score"),
            ownership: Ownership::Unknown,
            protection: Protection::Unknown,
            category: DataCategory::Unknown,
            size_bytes: Some(128),
            restore: RestoreCapability::Unknown,
        },
        source: EvidenceSourceKind::InstallTree,
        kind: EvidenceObjectKind::File,
        link_count: Some(1),
        owners: vec![EvidenceOwnerEdge {
            application_id: selected.id,
            relationship: EvidenceRelationship::Inferred,
        }],
        origins: vec![EvidenceOrigin::InstallTree],
        registry_proof: None,
        value_read: None,
        file_origin: Some(EvidenceFileOrigin::StandardInstallRoot),
        shortcut_proof: None,
    };
    let mut root_row = file.clone();
    root_row.kind = EvidenceObjectKind::Directory;
    root_row.candidate.id = CandidateId::new();
    root_row.candidate.object.id = ObjectId::new();
    root_row.candidate.object.location = ObjectLocation::File {
        path: root,
        identity: Some(FileIdentity {
            volume_serial: 1,
            file_id: [4; 16],
        }),
        owner_sid: None,
    };
    root_row.candidate.object.snapshot.logical_bytes = None;
    root_row.candidate.object.snapshot.allocated_bytes = None;
    root_row.candidate.size_bytes = None;
    root_row.candidate.confidence = Confidence::new(59).expect("context score");
    root_row
        .candidate
        .evidence
        .push(EvidenceFactReason::DirectoryContext.fact(at));
    let component = EvidenceMsiComponent {
        component_code: uuid::Uuid::new_v4(),
        observed_at: at,
        clients: vec![EvidenceMsiClientEdge {
            context: EvidenceMsiContext::Machine,
            application_id: peer.id,
        }],
        client_coverage: vec![
            EvidenceMsiClientCoverage {
                context: EvidenceMsiContext::Machine,
                status: EvidenceCoverageStatus::Complete,
                observed: 2,
                selected: 1,
                known: 1,
                unknown: 0,
                issues: 0,
            },
            EvidenceMsiClientCoverage {
                context: EvidenceMsiContext::CurrentUserManaged,
                status: EvidenceCoverageStatus::Complete,
                observed: 0,
                selected: 0,
                known: 0,
                unknown: 0,
                issues: 0,
            },
            EvidenceMsiClientCoverage {
                context: EvidenceMsiContext::CurrentUserUnmanaged,
                status: EvidenceCoverageStatus::Complete,
                observed: 1,
                selected: 0,
                known: 0,
                unknown: 1,
                issues: 0,
            },
        ],
        key_path_status: EvidenceMsiKeyPathStatus::MatchedObservedFile,
        file_object: Some(object),
        file_identity: Some(FileIdentity {
            volume_serial: 1,
            file_id: [5; 16],
        }),
    };
    let report = EvidenceMsiReport {
        coverage: EvidenceMsiCoverage {
            context: Some(EvidenceMsiContext::Machine),
            status: EvidenceCoverageStatus::Complete,
            reason: EvidenceOriginReason::Completed,
            indexed: 2,
            matched: 1,
            emitted: 1,
            api_attempts: 20,
            issues: 0,
            known_clients_limited: false,
        },
        components: vec![component.clone()],
    };
    let mut result = EvidenceScanResult {
        msi_service_scope: rustyclear_domain::EvidenceMsiServiceScope::NotRequested,
        msi_services: None,
        msi_registry_scope: EvidenceMsiRegistryScope::NotRequested,
        msi_registry: None,
        id: anchor.id(),
        application_id: selected.id,
        mode: EvidenceScanMode::Quick,
        file_scope: EvidenceFileScope::InstallTreeOnly,
        msi_scope: EvidenceMsiScope::SelectedProductComponents,
        msi: Some(report),
        started_at: time(1101),
        finished_at: time(1103),
        coverage: vec![
            EvidenceCoverage {
                source: EvidenceSourceKind::InstallTree,
                status: EvidenceCoverageStatus::Complete,
                observed: 2,
                emitted: 2,
                skipped: 0,
                issues: 0,
            },
            EvidenceCoverage {
                source: EvidenceSourceKind::Registration,
                status: EvidenceCoverageStatus::Complete,
                observed: 0,
                emitted: 0,
                skipped: 0,
                issues: 0,
            },
        ],
        origin_coverage: vec![
            EvidenceOriginCoverage {
                origin: EvidenceOrigin::InstallTree,
                status: EvidenceCoverageStatus::Complete,
                reason: EvidenceOriginReason::Completed,
                observed: 2,
                emitted: 2,
                skipped: 0,
                issues: 0,
                raw_value_reads: 0,
                raw_bytes_read: 0,
            },
            EvidenceOriginCoverage {
                origin: EvidenceOrigin::ExactRegistration,
                status: EvidenceCoverageStatus::Complete,
                reason: EvidenceOriginReason::Completed,
                observed: 0,
                emitted: 0,
                skipped: 0,
                issues: 0,
                raw_value_reads: 0,
                raw_bytes_read: 0,
            },
        ],
        file_origin_coverage: vec![EvidenceFileOriginCoverage {
            origin: EvidenceFileOrigin::StandardInstallRoot,
            status: EvidenceCoverageStatus::Complete,
            reason: EvidenceOriginReason::Completed,
            observed: 2,
            emitted: 2,
            skipped: 0,
            issues: 0,
            link_reads: 0,
            link_bytes_read: 0,
        }],
        rows: vec![root_row, file],
    };
    let root_row = result.rows.remove(0);
    result.coverage[0].observed = 1;
    result.coverage[0].emitted = 1;
    result.origin_coverage[0].observed = 1;
    result.origin_coverage[0].emitted = 1;
    result.file_origin_coverage[0].observed = 1;
    result.file_origin_coverage[0].emitted = 1;
    assert!(
        db.commit_evidence_scan_at(&anchor, &result, time(1104))
            .is_err(),
        "no physical link without accepted selected root"
    );
    result.rows.insert(0, root_row);
    result.coverage[0].observed = 2;
    result.coverage[0].emitted = 2;
    result.origin_coverage[0].observed = 2;
    result.origin_coverage[0].emitted = 2;
    result.file_origin_coverage[0].observed = 2;
    result.file_origin_coverage[0].emitted = 2;
    let valid = result.msi.clone().expect("MSI report");
    result.msi.as_mut().expect("report").components[0].clients[0].application_id =
        ApplicationId::new();
    assert!(
        db.commit_evidence_scan_at(&anchor, &result, time(1104))
            .is_err(),
        "unknown peer cannot become mapped app"
    );
    result.msi = Some(valid.clone());
    result.msi.as_mut().expect("report").components[0].file_object = Some(ObjectId::new());
    assert!(
        db.commit_evidence_scan_at(&anchor, &result, time(1104))
            .is_err(),
        "no unrelated physical object"
    );
    result.msi = Some(valid.clone());
    result.msi.as_mut().expect("report").components[0].file_identity = Some(FileIdentity {
        volume_serial: 1,
        file_id: [6; 16],
    });
    assert!(
        db.commit_evidence_scan_at(&anchor, &result, time(1104))
            .is_err(),
        "different physical identity"
    );
    result.msi = Some(valid.clone());
    result.msi.as_mut().expect("report").components[0].client_coverage[0].selected = 0;
    assert!(
        db.commit_evidence_scan_at(&anchor, &result, time(1104))
            .is_err(),
        "actual selected MSI membership required"
    );
    result.msi = Some(valid.clone());
    result.msi.as_mut().expect("report").coverage.api_attempts = 2;
    assert!(
        db.commit_evidence_scan_at(&anchor, &result, time(1104))
            .is_err(),
        "insufficient actual index and two-pass client attempts"
    );
    result.msi = Some(valid);
    let id = db
        .commit_evidence_scan_at(&anchor, &result, time(1104))
        .expect("immutable MSI graph");
    drop(db);
    let db = store(&dir).expect("reopen");
    let page = db
        .evidence_scan_page(id, 0, 2)
        .expect("read exact component graph");
    assert_eq!(
        page.header.msi_scope,
        Some(EvidenceMsiScope::SelectedProductComponents)
    );
    let report = page.header.msi.expect("report");
    assert!(report.components[0] == component);
    assert_eq!(page.rows[1].candidate.ownership, Ownership::Unknown);
    assert_eq!(
        page.header.msi_registry_scope,
        Some(EvidenceMsiRegistryScope::NotRequested)
    );
    assert!(db.snapshot().expect("metadata only").history.is_empty());
    drop(db);
    {
        let connection = rusqlite::Connection::open(dir.path().join("state.sqlite3"))
            .expect("isolated v11 fixture");
        schema::configure(&connection).expect("fixture config");
        connection.execute_batch("DROP TABLE manual_snapshot_sessions; DROP TABLE quarantine_copy_attempts; DROP TABLE package_removal_attempts; DROP TABLE package_operation_applications; DROP TABLE standard_uninstall_attempts; DROP TABLE package_family_data_reports; DROP TABLE package_dependency_reports; DROP TABLE package_entries; DROP TABLE package_identities; DROP TABLE package_catalog_state; DROP TABLE quarantine_registry_events; DROP TABLE quarantine_file_events; DROP TABLE quarantine_events; DROP TABLE quarantine_receipts; DROP TABLE quarantine_manifests; DROP TABLE quarantine_preferences; DROP TABLE portable_entries; DROP TABLE evidence_msi_service_relations; DROP TABLE evidence_msi_service_nodes; DROP TABLE evidence_msi_service_scan_modes; DROP TABLE evidence_rule_evaluations; DROP TABLE evidence_rule_scan_modes; DROP TABLE rule_changes; DROP TABLE rule_active; DROP TABLE rule_revisions; DROP TABLE rules; DROP TABLE rule_catalog_state; DROP TABLE evidence_msi_registry_relations; DROP TABLE evidence_msi_registry_nodes; DROP TABLE evidence_msi_registry_scan_modes; PRAGMA user_version=11;").expect("construct v11 fixture");
    }
    let mut db = store(&dir).expect("v11 graph migrates to v12");
    let previous = db
        .evidence_scan_page(id, 0, 2)
        .expect("actual old MSI graph");
    assert_eq!(previous.header.msi_registry_scope, None);
    assert!(previous.header.msi_registry.is_none());
    assert!(previous.header.msi.expect("preserved D1").components[0] == component);
    request.msi_registry_scope = EvidenceMsiRegistryScope::SelectedSharedKeyContexts;
    request.msi_scope = EvidenceMsiScope::NotRequested;
    request.msi_selected = None;
    assert!(
        db.prepare_evidence_scan_at(&request, time(1101)).is_err(),
        "no registry context without actual D1 consent"
    );
    request.msi_scope = EvidenceMsiScope::SelectedProductComponents;
    request.msi_selected = Some(selected.identity.clone());
    let registry_anchor = db
        .prepare_evidence_scan_at(&request, time(1101))
        .expect("explicit selected shared key context");
    result.id = registry_anchor.id();
    result.finished_at = time(1104); // latest distinct graph timestamp
    result.msi_registry_scope = EvidenceMsiRegistryScope::SelectedSharedKeyContexts;
    let msi = result.msi.as_mut().expect("D1 current component graph");
    // Actual component membership only, no local file key path for the two
    // registered TypeLib-context components.
    let mut a = component.clone();
    a.component_code = uuid::Uuid::new_v4();
    a.key_path_status = EvidenceMsiKeyPathStatus::RegistryReference;
    a.file_object = None;
    a.file_identity = None;
    let mut b = a.clone();
    b.component_code = uuid::Uuid::new_v4();
    msi.components.extend([a.clone(), b.clone()]);
    msi.coverage.indexed = 3;
    msi.coverage.matched = 3;
    msi.coverage.emitted = 3;
    msi.coverage.api_attempts = 60;
    let key = EvidenceMsiRegistryKey {
        origin: EvidenceMsiRegistryOrigin::MachineTypeLibKey,
        hive: RegistryHive::Machine,
        view: RegistryView::Shared,
        key: WindowsText::new(
            format!(r"Software\Classes\TypeLib\{{{}}}", uuid::Uuid::new_v4())
                .encode_utf16()
                .collect(),
        )
        .expect("exact TypeLib key"),
        last_write: 1,
        subkeys: 0,
        values: 1,
    };
    let node_id = ObjectId::new();
    let node = EvidenceMsiRegistryNode {
        id: node_id,
        key: key.clone(),
        existing_object: None,
    };
    let contexts = EvidenceMsiRegistryReport {
        coverage: EvidenceMsiRegistryCoverage {
            status: EvidenceCoverageStatus::Complete,
            reason: EvidenceOriginReason::Completed,
            components: 3,
            registry_locators: 2,
            eligible: 2,
            emitted: 2,
            metadata_attempts: 48,
            issues: 0,
        },
        nodes: vec![node.clone()],
        relations: vec![
            EvidenceMsiRegistryRelation {
                component_code: component.component_code,
                observed_at: at,
                outcome: EvidenceMsiRegistryOutcome::NoLocalRegistryLocator,
                node_id: None,
            },
            EvidenceMsiRegistryRelation {
                component_code: a.component_code,
                observed_at: at,
                outcome: EvidenceMsiRegistryOutcome::ObservedKey,
                node_id: Some(node_id),
            },
            EvidenceMsiRegistryRelation {
                component_code: b.component_code,
                observed_at: at,
                outcome: EvidenceMsiRegistryOutcome::ObservedKey,
                node_id: Some(node_id),
            },
        ],
    };
    result.msi_registry = Some(contexts.clone());
    let wrong = result.msi_registry.as_mut().expect("contexts");
    wrong.nodes[0].key.view = RegistryView::View64;
    assert!(
        db.commit_evidence_scan_at(&registry_anchor, &result, time(1104))
            .is_err(),
        "no guessed WOW64 view"
    );
    result.msi_registry = Some(contexts.clone());
    let wrong = result.msi_registry.as_mut().expect("contexts");
    wrong.relations[1].component_code = uuid::Uuid::new_v4();
    assert!(
        db.commit_evidence_scan_at(&registry_anchor, &result, time(1104))
            .is_err(),
        "no context without current D1 membership"
    );
    result.msi_registry = Some(contexts.clone());
    let wrong = result.msi_registry.as_mut().expect("contexts");
    let mut duplicate = wrong.nodes[0].clone();
    duplicate.id = ObjectId::new();
    duplicate.key.key = WindowsText::new(
        String::from_utf16(duplicate.key.key.as_wide())
            .expect("ascii")
            .to_ascii_uppercase()
            .encode_utf16()
            .collect(),
    )
    .expect("same logical key");
    wrong.relations[2].node_id = Some(duplicate.id);
    wrong.nodes.push(duplicate);
    assert!(
        db.commit_evidence_scan_at(&registry_anchor, &result, time(1104))
            .is_err(),
        "no ordinal duplicate logical key"
    );
    result.msi_registry = Some(contexts.clone());
    let wrong = result.msi_registry.as_mut().expect("contexts");
    wrong.nodes[0].id = object;
    wrong.nodes[0].existing_object = Some(object);
    wrong.relations[1].node_id = Some(object);
    wrong.relations[2].node_id = Some(object);
    assert!(
        db.commit_evidence_scan_at(&registry_anchor, &result, time(1104))
            .is_err(),
        "ordinary file never an existing logical registry key"
    );
    result.msi_registry = Some(contexts.clone());
    let wrong = result.msi_registry.as_mut().expect("contexts");
    wrong.coverage.metadata_attempts = 1;
    assert!(
        db.commit_evidence_scan_at(&registry_anchor, &result, time(1104))
            .is_err(),
        "insufficient actual metadata proof attempts"
    );
    result.msi_registry = Some(contexts.clone());
    let id = db
        .commit_evidence_scan_at(&registry_anchor, &result, time(1104))
        .expect("deduplicated component key context graph");
    drop(db);
    let db = store(&dir).expect("reopen v12");
    let current = db
        .evidence_scan_page(id, 0, 2)
        .expect("read exact key context graph");
    assert_eq!(
        current.header.msi_registry_scope,
        Some(EvidenceMsiRegistryScope::SelectedSharedKeyContexts)
    );
    assert!(current.header.msi_registry.expect("contexts") == contexts);
    assert_eq!(current.rows.len(), 2, "no new cleanup candidate");
    assert!(db.snapshot().expect("metadata only").history.is_empty());
    assert!(
        db.rule_evaluation(id)
            .expect("current v13 report")
            .expect("explicit current marker")
            .evaluations
            .is_empty()
    );
    drop(db);
    {
        let connection = rusqlite::Connection::open(dir.path().join("state.sqlite3"))
            .expect("isolated v12 fixture");
        schema::configure(&connection).expect("fixture config");
        connection.execute_batch("DROP TABLE manual_snapshot_sessions; DROP TABLE quarantine_copy_attempts; DROP TABLE package_removal_attempts; DROP TABLE package_operation_applications; DROP TABLE standard_uninstall_attempts; DROP TABLE package_family_data_reports; DROP TABLE package_dependency_reports; DROP TABLE package_entries; DROP TABLE package_identities; DROP TABLE package_catalog_state; DROP TABLE quarantine_registry_events; DROP TABLE quarantine_file_events; DROP TABLE quarantine_events; DROP TABLE quarantine_receipts; DROP TABLE quarantine_manifests; DROP TABLE quarantine_preferences; DROP TABLE portable_entries; DROP TABLE evidence_msi_service_relations; DROP TABLE evidence_msi_service_nodes; DROP TABLE evidence_msi_service_scan_modes; DROP TABLE evidence_rule_evaluations; DROP TABLE evidence_rule_scan_modes; DROP TABLE rule_changes; DROP TABLE rule_active; DROP TABLE rule_revisions; DROP TABLE rules; DROP TABLE rule_catalog_state; PRAGMA user_version=12;").expect("construct exact v12 fixture");
    }
    let mut db = store(&dir).expect("v12 graph to v13");
    assert!(db.rule_evaluation(id).expect("legacy").is_none());
    assert!(
        db.evidence_scan_page(id, 0, 2)
            .expect("old D2a graph")
            .header
            .msi_registry
            .is_some()
    );
    let initial_catalog = db.rule_catalog().expect("actual empty catalog");
    assert_eq!(initial_catalog.generation, 0);
    assert!(initial_catalog.rules.is_empty());
    // New observed graph with independently current root/physical identities,
    // a distinct scan marker and distinct in-scan object ids. Synthetic only.
    let refresh_result = |result: &mut EvidenceScanResult,
                          anchor: &crate::EvidenceScanAnchor,
                          start: i64,
                          at: i64,
                          finish: i64| {
        result.id = anchor.id();
        result.started_at = time(start);
        result.finished_at = time(finish);
        let mut ids = std::collections::HashMap::new();
        for row in &mut result.rows {
            let old = row.candidate.object.id;
            row.candidate.object.id = ObjectId::new();
            row.candidate.id = CandidateId::new();
            ids.insert(old, row.candidate.object.id);
            row.candidate.object.snapshot.observed_at = time(at);
            for fact in &mut row.candidate.evidence {
                fact.observed_at = time(at);
            }
        }
        for component in &mut result.msi.as_mut().expect("D1").components {
            component.observed_at = time(at);
            if let Some(old) = component.file_object {
                component.file_object = ids.get(&old).copied();
            }
        }
        let registry = result.msi_registry.as_mut().expect("D2");
        for relation in &mut registry.relations {
            relation.observed_at = time(at);
        }
    };
    let anchor = db
        .prepare_evidence_scan_at(&request, time(1110))
        .expect("fresh graph");
    refresh_result(&mut result, &anchor, 1110, 1111, 1112);
    let current_id = db
        .commit_evidence_scan_at(&anchor, &result, time(1113))
        .expect("actual current graph, no rules");
    let current_object = result.rows[1].candidate.object.id;
    let mut author = crate::RuleAuthorRequest {
        current: request.review.clone(),
        version,
        scan_id: current_id,
        object_id: current_object,
        effect: RuleEffect::Exclude,
        requirements: RuleRequirements {
            complete_source: true,
            single_link: true,
            no_other_observed_owner: true,
        },
        edit: None,
    };
    let draft = db
        .prepare_rule_draft_at(&author, time(1114))
        .expect("exact observed captured reference review");
    assert_eq!(draft.generation(), 0);
    assert!(matches!(
        db.save_rule_draft(
            &draft,
            crate::RuleSaveMode::ActivateReviewed,
            &std::sync::atomic::AtomicBool::new(true)
        ),
        Err(StorageError::RuleCancelled)
    ));
    assert_eq!(db.rule_catalog().expect("cancelled no write").generation, 0);
    assert!(
        matches!(&draft.definition().reference,RuleReference::File{relative,..} if relative.len()==1 && relative[0].as_wide()=="fixture.exe".encode_utf16().collect::<Vec<_>>())
    );
    let mut unknown = serde_json::to_value(draft.definition()).expect("strict schema");
    unknown["unexpected"] = serde_json::Value::Bool(true);
    assert!(serde_json::from_value::<LocalRuleDefinition>(unknown).is_err());
    let detail = db
        .save_rule_draft_at(&draft, crate::RuleSaveMode::ActivateReviewed, time(1115))
        .expect("immutable revision1 and explicit activation");
    let rule_id = detail.id;
    assert_eq!(
        (
            detail.latest_revision,
            detail.active_revision,
            detail.generation
        ),
        (1, Some(1), 2)
    );
    author.edit = Some(RuleVersion {
        id: rule_id,
        revision: 1,
    });
    author.effect = RuleEffect::RequireReview;
    let draft2 = db
        .prepare_rule_draft_at(&author, time(1116))
        .expect("new reviewed effect, same exact reference");
    let detail = db
        .save_rule_draft_at(&draft2, crate::RuleSaveMode::KeepInactive, time(1117))
        .expect("immutable edit without activation");
    assert_eq!(
        (
            detail.latest_revision,
            detail.active_revision,
            detail.generation
        ),
        (2, Some(1), 3)
    );
    let mut activation = crate::RuleActivationRequest {
        current: request.review.clone(),
        version,
        scan_id: current_id,
        object_id: current_object,
        rule: RuleVersion {
            id: rule_id,
            revision: 2,
        },
        expected_active: Some(1),
        expected_generation: 3,
    };
    let detail = db
        .activate_rule_at(&activation, time(1118))
        .expect("explicit current proof activation");
    assert_eq!((detail.active_revision, detail.generation), (Some(2), 4));
    let preview = db
        .evaluate_current_rules_at(&request.review, version, current_id, time(1118))
        .expect("current active overlay");
    assert_eq!(preview.generation, 4);
    assert_eq!(preview.evaluations[0].effect, RuleEffect::RequireReview);
    assert!(
        db.rule_evaluation(current_id)
            .expect("immutable current capture report")
            .expect("new capture")
            .evaluations
            .is_empty()
    );
    activation.rule.revision = 1;
    activation.expected_active = Some(2);
    activation.expected_generation = 4;
    let detail = db
        .activate_rule_at(&activation, time(1119))
        .expect("explicit rollback same observed source");
    assert_eq!((detail.active_revision, detail.generation), (Some(1), 5));
    assert_eq!(detail.changes[0].kind, crate::RuleChangeKind::RolledBack);
    assert!(
        db.save_rule_draft_at(&draft2, crate::RuleSaveMode::ActivateReviewed, time(1120))
            .is_err(),
        "stale review/generation cannot activate"
    );
    let anchor = db
        .prepare_evidence_scan_at(&request, time(1121))
        .expect("fresh observed graph");
    refresh_result(&mut result, &anchor, 1121, 1122, 1123);
    let matched_id = db
        .commit_evidence_scan_at(&anchor, &result, time(1124))
        .expect("rule overlay evaluation");
    let actual = db
        .rule_evaluation(matched_id)
        .expect("report")
        .expect("current evaluation");
    assert_eq!(actual.generation, 5);
    assert_eq!(actual.evaluations.len(), 1);
    let row = &actual.evaluations[0];
    assert_eq!(
        (row.version.revision, row.effect, row.status, row.object_id),
        (
            1,
            RuleEffect::Exclude,
            RuleEvaluationStatus::Matched,
            Some(result.rows[1].candidate.object.id)
        )
    );
    assert_eq!(result.rows[1].candidate.ownership, Ownership::Unknown);
    let anchor = db
        .prepare_evidence_scan_at(&request, time(1125))
        .expect("replacement observation");
    refresh_result(&mut result, &anchor, 1125, 1126, 1127);
    let replacement = FileIdentity {
        volume_serial: 1,
        file_id: [9; 16],
    };
    let ObjectLocation::File { identity, .. } = &mut result.rows[1].candidate.object.location
    else {
        panic!("actual file fixture");
    };
    *identity = Some(replacement);
    result.msi.as_mut().expect("D1").components[0].file_identity = Some(replacement);
    let replacement_id = db
        .commit_evidence_scan_at(&anchor, &result, time(1128))
        .expect("different current physical identity");
    let replaced = db
        .rule_evaluation(replacement_id)
        .expect("report")
        .expect("current evaluation");
    assert_eq!(
        replaced.evaluations[0].status,
        RuleEvaluationStatus::NotObserved
    );
    activation.scan_id = replacement_id;
    activation.object_id = result.rows[1].candidate.object.id;
    activation.rule.revision = 2;
    activation.expected_active = Some(1);
    activation.expected_generation = 5;
    assert!(
        db.activate_rule_at(&activation, time(1129)).is_err(),
        "same path is not prior physical identity"
    );
    let detail = db
        .deactivate_rule(rule_id, 1, 5, &std::sync::atomic::AtomicBool::new(false))
        .expect("explicit fail-safe local disable");
    assert_eq!((detail.active_revision, detail.generation), (None, 6));
    let after = db
        .rule_evaluation(matched_id)
        .expect("historical report")
        .expect("immutable prior generation");
    assert!(after == actual);
    db.connection
        .execute(
            "INSERT INTO rule_active(rule_id,revision) VALUES(?1,1)",
            [rule_id.to_string()],
        )
        .expect("isolated invalid pointer");
    assert!(matches!(
        db.rule_catalog(),
        Err(StorageError::CorruptDatabase)
    ));
    db.connection
        .execute(
            "DELETE FROM rule_active WHERE rule_id=?1",
            [rule_id.to_string()],
        )
        .expect("restore fixture pointer");
    let mut wrong = detail.revisions[0].clone();
    if let RuleReference::File { relative, .. } = &mut wrong.reference {
        relative[0] =
            WindowsText::new("unrelated.exe".encode_utf16().collect()).expect("fixture component");
    }
    let valid = crate::codec::encode(&detail.revisions[0]).expect("fixture original");
    db.connection
        .execute(
            "UPDATE rule_revisions SET record=?1 WHERE rule_id=?2 AND revision=1",
            params![
                crate::codec::encode(&wrong).expect("fixture wrong capture"),
                rule_id.to_string()
            ],
        )
        .expect("isolated mismatched capture");
    assert!(matches!(
        db.rule_detail(rule_id),
        Err(StorageError::CorruptDatabase)
    ));
    db.connection
        .execute(
            "UPDATE rule_revisions SET record=?1 WHERE rule_id=?2 AND revision=1",
            params![valid, rule_id.to_string()],
        )
        .expect("restore fixture reference");
    drop(db);
    let db = store(&dir).expect("reopen local rules");
    let detail = db
        .rule_detail(rule_id)
        .expect("immutable revisions/history");
    assert_eq!(
        (
            detail.latest_revision,
            detail.active_revision,
            detail.generation
        ),
        (2, None, 6)
    );
    assert!(db.snapshot().expect("metadata only").history.is_empty());
    drop(db);
    {
        let connection = rusqlite::Connection::open(dir.path().join("state.sqlite3"))
            .expect("isolated v13 fixture");
        schema::configure(&connection).expect("fixture config");
        connection.execute_batch("DROP TABLE manual_snapshot_sessions; DROP TABLE quarantine_copy_attempts; DROP TABLE package_removal_attempts; DROP TABLE package_operation_applications; DROP TABLE standard_uninstall_attempts; DROP TABLE package_family_data_reports; DROP TABLE package_dependency_reports; DROP TABLE package_entries; DROP TABLE package_identities; DROP TABLE package_catalog_state; DROP TABLE quarantine_registry_events; DROP TABLE quarantine_file_events; DROP TABLE quarantine_events; DROP TABLE quarantine_receipts; DROP TABLE quarantine_manifests; DROP TABLE quarantine_preferences; DROP TABLE portable_entries; DROP TABLE evidence_msi_service_relations; DROP TABLE evidence_msi_service_nodes; DROP TABLE evidence_msi_service_scan_modes; PRAGMA user_version=13;").expect("exact v13 fixture");
    }
    let mut db = store(&dir).expect("v13 nonempty rule and graph to v14");
    let historical = db
        .evidence_scan_page(matched_id, 0, 2)
        .expect("previous graph");
    assert_eq!(historical.header.msi_service_scope, None);
    assert!(historical.header.msi_services.is_none());
    assert_eq!(
        db.rule_detail(rule_id).expect("v13 preserved").generation,
        6
    );
    assert!(
        db.rule_evaluation(matched_id)
            .expect("immutable old rule evaluation")
            .expect("actual capture")
            == actual
    );
    request.msi_service_scope = EvidenceMsiServiceScope::SelectedMachineServices;
    request.msi_registry_scope = EvidenceMsiRegistryScope::NotRequested;
    request.msi_scope = EvidenceMsiScope::NotRequested;
    request.msi_selected = None;
    assert!(
        db.prepare_evidence_scan_at(&request, time(1130)).is_err(),
        "no service scope without D1"
    );
    request.msi_scope = EvidenceMsiScope::SelectedProductComponents;
    request.msi_selected = Some(selected.identity.clone());
    let anchor = db
        .prepare_evidence_scan_at(&request, time(1130))
        .expect("explicit selected machine service scope");
    refresh_result(&mut result, &anchor, 1130, 1131, 1132);
    let contradictory_registry = result.msi_registry.clone();
    result.msi_registry_scope = EvidenceMsiRegistryScope::NotRequested;
    result.msi_registry = None;
    result.msi_service_scope = EvidenceMsiServiceScope::SelectedMachineServices;
    let msi = result.msi.as_ref().expect("actual current D1");
    let metadata = EvidenceServiceMetadata {
        name: WindowsText::new("SyntheticUpdater".encode_utf16().collect()).expect("fixture name"),
        start: EvidenceServiceStart::Demand,
        state: EvidenceServiceState::Stopped,
        account: EvidenceServiceAccount::Other,
        dependency_count: 1,
        arguments_present: true,
    };
    let service = EvidenceMsiServiceReport {
        coverage: EvidenceMsiServiceCoverage {
            status: EvidenceCoverageStatus::Complete,
            reason: EvidenceOriginReason::Completed,
            components: 3,
            service_locators: 2,
            eligible: 2,
            locator_attempts: 2,
            emitted: 2,
            api_attempts: 13,
            issues: 0,
        },
        nodes: vec![EvidenceMsiServiceNode {
            id: 0,
            metadata,
            file_object: result.rows[1].candidate.object.id,
            file_identity: replacement,
        }],
        relations: msi
            .components
            .iter()
            .enumerate()
            .map(|(index, c)| EvidenceMsiServiceRelation {
                component_code: c.component_code,
                observed_at: c.observed_at,
                outcome: if index == 0 {
                    EvidenceMsiServiceOutcome::NoExactTerminalLocator
                } else {
                    EvidenceMsiServiceOutcome::ObservedService
                },
                node: (index != 0).then_some(0),
            })
            .collect(),
        task_anchor: EvidenceTaskAnchorAvailability::UnavailableNoExactAnchor,
    };
    result.msi_services = Some(service.clone());
    result.msi_services.as_mut().expect("service fixture").nodes[0].file_object =
        result.rows[0].candidate.object.id;
    assert!(
        db.commit_evidence_scan_at(&anchor, &result, time(1133))
            .is_err(),
        "service only actual ordinary file, not root Directory"
    );
    result.msi_services = Some(service.clone());
    result.msi_services.as_mut().expect("service fixture").nodes[0].file_identity = FileIdentity {
        volume_serial: 1,
        file_id: [7; 16],
    };
    assert!(
        db.commit_evidence_scan_at(&anchor, &result, time(1133))
            .is_err(),
        "service requires same observed physical identity"
    );
    result.msi_services = Some(service.clone());
    result
        .msi_services
        .as_mut()
        .expect("service fixture")
        .coverage
        .api_attempts = 12;
    assert!(
        db.commit_evidence_scan_at(&anchor, &result, time(1133))
            .is_err(),
        "one manager and six calls per accepted relation"
    );
    result.msi_services = Some(service.clone());
    result
        .msi_services
        .as_mut()
        .expect("service fixture")
        .relations[2]
        .component_code = uuid::Uuid::new_v4();
    assert!(
        db.commit_evidence_scan_at(&anchor, &result, time(1133))
            .is_err(),
        "no synthetic unselected relation"
    );
    result.msi_services = Some(service.clone());
    let ObjectLocation::File { path, .. } = &mut result.rows[1].candidate.object.location else {
        panic!("fixture file")
    };
    let old_path = std::mem::replace(
        path,
        WindowsText::new(
            r"C:\Program Files\SyntheticMSI\fixture.dat"
                .encode_utf16()
                .collect(),
        )
        .expect("nonexecutable fixture"),
    );
    assert!(
        db.commit_evidence_scan_at(&anchor, &result, time(1133))
            .is_err(),
        "service link must be actual .exe row"
    );
    let mut no_matches = service.clone();
    no_matches.nodes.clear();
    no_matches.coverage.service_locators = 0;
    no_matches.coverage.eligible = 0;
    no_matches.coverage.locator_attempts = 0;
    no_matches.coverage.emitted = 0;
    no_matches.coverage.api_attempts = 0;
    for relation in &mut no_matches.relations {
        relation.outcome = EvidenceMsiServiceOutcome::NoExactTerminalLocator;
        relation.node = None;
    }
    result.msi_services = Some(no_matches);
    assert!(
        db.commit_evidence_scan_at(&anchor, &result, time(1133))
            .is_err(),
        "even empty complete scope requires actual accepted one-link exe index"
    );
    result.msi_services = Some(service.clone());
    let ObjectLocation::File { path, .. } = &mut result.rows[1].candidate.object.location else {
        panic!("fixture file")
    };
    *path = old_path;
    request.msi_registry_scope = EvidenceMsiRegistryScope::SelectedSharedKeyContexts;
    let both = db
        .prepare_evidence_scan_at(&request, time(1130))
        .expect("both independent explicit modes");
    result.id = both.id();
    result.msi_registry_scope = request.msi_registry_scope;
    result.msi_registry = contradictory_registry;
    assert!(
        db.commit_evidence_scan_at(&both, &result, time(1133))
            .is_err(),
        "same actual component cannot be TypeLib key and terminal Services locator"
    );
    result.id = anchor.id();
    result.msi_registry_scope = EvidenceMsiRegistryScope::NotRequested;
    result.msi_registry = None;
    let service_id = db
        .commit_evidence_scan_at(&anchor, &result, time(1133))
        .expect("two actual component links and one service node");
    drop(db);
    let db = store(&dir).expect("reopen v14");
    let page = db
        .evidence_scan_page(service_id, 0, 2)
        .expect("read-only service graph");
    assert_eq!(
        page.header.msi_service_scope,
        Some(EvidenceMsiServiceScope::SelectedMachineServices)
    );
    assert!(page.header.msi_services.expect("exact service report") == service);
    assert_eq!(page.rows.len(), 2);
    assert_eq!(page.rows[1].candidate.ownership, Ownership::Unknown);
    assert!(db.snapshot().expect("metadata only").history.is_empty());
    drop(db);
    {
        let conn = rusqlite::Connection::open(dir.path().join("state.sqlite3"))
            .expect("isolated v14 fixture");
        schema::configure(&conn).expect("fixture config");
        conn.execute_batch("DROP TABLE manual_snapshot_sessions; DROP TABLE quarantine_copy_attempts; DROP TABLE package_removal_attempts; DROP TABLE package_operation_applications; DROP TABLE standard_uninstall_attempts; DROP TABLE package_family_data_reports; DROP TABLE package_dependency_reports; DROP TABLE package_entries; DROP TABLE package_identities; DROP TABLE package_catalog_state; DROP TABLE quarantine_registry_events; DROP TABLE quarantine_file_events; DROP TABLE quarantine_events; DROP TABLE quarantine_receipts; DROP TABLE quarantine_manifests; DROP TABLE quarantine_preferences; DROP TABLE portable_entries; PRAGMA user_version=14;")
            .expect("construct exact nonempty v14");
    }
    let db = store(&dir).expect("v14 to v15 with no invented portable records");
    assert!(
        db.portable_catalog()
            .expect("fresh manual catalogue")
            .is_empty()
    );
    assert!(
        db.evidence_scan_page(service_id, 0, 2)
            .expect("old service graph")
            .header
            .msi_services
            .expect("preserved service evidence")
            == service
    );
    assert_eq!(
        db.rule_detail(rule_id)
            .expect("preserved rule history")
            .generation,
        6
    );
    assert!(db.snapshot().expect("metadata only").history.is_empty());
}

#[test]
fn portable_catalogue_is_manual_cas_metadata_only_with_stale_physical_identity() {
    use crate::PortableRefreshResult;
    use rustyclear_domain::*;
    use std::sync::atomic::AtomicBool;
    let dir = fixture();
    let mut db = store(&dir).expect("portable local fixture");
    let text =
        |value: &str| WindowsText::new(value.encode_utf16().collect()).expect("synthetic path");
    let folder = PortableObservation {
        selection: PortableSelection {
            kind: PortableTargetKind::Folder,
            path: text(r"D:\Portable\Fixture"),
            inspect_pe: false,
        },
        identity: FileIdentity {
            volume_serial: 3,
            file_id: [1; 16],
        },
        last_write: 7,
        observed_at: time(1000),
        coverage: PortableCoverage {
            status: PortableCoverageStatus::Partial,
            entries_seen: 3,
            files: 1,
            directories: 1,
            skipped: 1,
            unique_files: 1,
            hardlinked_entries: 1,
            unknown_size_files: 1,
            issues: 1,
            logical_bytes: 128,
            allocated_bytes: 4096,
        },
        pe: PortablePeStatus::NotRequested,
    };
    let entry = db
        .add_portable_observation_at(&folder, time(1001))
        .expect("explicit folder preview saved");
    assert_eq!(entry.revision, 1);
    assert!(
        db.add_portable_observation_at(&folder, time(1001)).is_err(),
        "same physical reference is not duplicated"
    );
    let mut alias = folder.clone();
    alias.selection.path = text(r"d:\portable\fixture");
    alias.identity.file_id = [9; 16];
    assert!(
        db.add_portable_observation_at(&alias, time(1001)).is_err(),
        "case alias conflicting identity cannot silently remap"
    );
    alias.selection.path = text(r"D:\Portable\Other");
    alias.identity = folder.identity;
    assert!(
        db.add_portable_observation_at(&alias, time(1001)).is_err(),
        "physical identity at another path not merged"
    );
    alias.identity.file_id = [9; 16];
    assert!(matches!(
        db.add_portable_observation_at(&alias, time(301001)),
        Err(StorageError::PortableStale)
    ));
    assert!(matches!(
        db.add_portable_observation(&alias, std::time::Instant::now(), &AtomicBool::new(true)),
        Err(StorageError::PortableCancelled)
    ));
    assert!(matches!(
        db.add_portable_observation(&alias, std::time::Instant::now(), &AtomicBool::new(false)),
        Err(StorageError::PortableStale)
    ));
    let exe = PortableObservation {
        selection: PortableSelection {
            kind: PortableTargetKind::Executable,
            path: text(r"D:\Portable\Fixture\agent.exe"),
            inspect_pe: false,
        },
        identity: FileIdentity {
            volume_serial: 3,
            file_id: [2; 16],
        },
        last_write: 8,
        observed_at: time(1002),
        coverage: PortableCoverage {
            status: PortableCoverageStatus::Complete,
            entries_seen: 1,
            files: 1,
            directories: 0,
            skipped: 0,
            unique_files: 1,
            hardlinked_entries: 0,
            unknown_size_files: 0,
            issues: 0,
            logical_bytes: 256,
            allocated_bytes: 4096,
        },
        pe: PortablePeStatus::NotRequested,
    };
    let executable = db
        .add_portable_observation_at(&exe, time(1003))
        .expect("separate user-added exact exe");
    let mut renewed = exe.clone();
    renewed.selection.inspect_pe = true;
    renewed.pe = PortablePeStatus::Observed(Architecture::X64);
    renewed.observed_at = time(1004);
    let current = db
        .refresh_portable_entry_at(
            executable.id,
            1,
            PortableRefreshResult::Observed(renewed.clone()),
            time(1004),
        )
        .expect("explicit new PE consent same identity");
    assert_eq!(current.revision, 2);
    assert!(current.observation == renewed);
    let stale = db
        .refresh_portable_entry_at(
            executable.id,
            2,
            PortableRefreshResult::Failed {
                reason: PortableObserveError::Changed,
                checked_at: time(1005),
            },
            time(1005),
        )
        .expect("actual changed check keeps old metadata");
    assert_eq!(stale.latest_failure, Some(PortableObserveError::Changed));
    assert!(stale.observation == renewed);
    renewed.identity.file_id = [3; 16];
    renewed.observed_at = time(1006);
    assert!(matches!(
        db.refresh_portable_entry_at(
            executable.id,
            3,
            PortableRefreshResult::Observed(renewed.clone()),
            time(1006)
        ),
        Err(StorageError::PortableStale)
    ));
    assert!(matches!(
        db.refresh_portable_entry_at(
            executable.id,
            2,
            PortableRefreshResult::Failed {
                reason: PortableObserveError::Missing,
                checked_at: time(1006)
            },
            time(1006)
        ),
        Err(StorageError::PortableStale)
    ));
    renewed.identity = exe.identity;
    renewed.selection.inspect_pe = false;
    renewed.pe = PortablePeStatus::NotRequested;
    renewed.observed_at = time(1007);
    let current = db
        .refresh_portable_entry_at(
            executable.id,
            3,
            PortableRefreshResult::Observed(renewed.clone()),
            time(1007),
        )
        .expect("same identity verified; PE off this read");
    assert_eq!((current.revision, current.latest_failure), (4, None));
    assert!(current.observation == renewed);
    assert!(
        db.forget_portable(executable.id, 3, &AtomicBool::new(false))
            .is_err()
    );
    assert!(matches!(
        db.forget_portable(executable.id, 4, &AtomicBool::new(true)),
        Err(StorageError::PortableCancelled)
    ));
    db.forget_portable(executable.id, 4, &AtomicBool::new(false))
        .expect("forget DB row only");
    drop(db);
    let db = store(&dir).expect("reopen manual catalogue");
    let actual = db.portable_catalog().expect("catalogue");
    assert_eq!(actual.len(), 1);
    assert!(actual[0] == entry);
    assert!(db.snapshot().expect("no operations").history.is_empty());
    let applications: i64 = db
        .connection
        .query_row("SELECT COUNT(*) FROM applications", [], |row| row.get(0))
        .expect("installed inventory");
    assert_eq!(applications, 0);
    drop(db);
    {
        let conn = rusqlite::Connection::open(dir.path().join("state.sqlite3"))
            .expect("isolated v15 fixture");
        schema::configure(&conn).expect("fixture config");
        conn.execute_batch("DROP TABLE manual_snapshot_sessions; DROP TABLE quarantine_copy_attempts; DROP TABLE package_removal_attempts; DROP TABLE package_operation_applications; DROP TABLE standard_uninstall_attempts; DROP TABLE package_family_data_reports; DROP TABLE package_dependency_reports; DROP TABLE package_entries; DROP TABLE package_identities; DROP TABLE package_catalog_state; DROP TABLE quarantine_registry_events; DROP TABLE quarantine_file_events; DROP TABLE quarantine_events; DROP TABLE quarantine_receipts; DROP TABLE quarantine_manifests; DROP TABLE quarantine_preferences; PRAGMA user_version=15;").expect("exact v15 fixture");
    }
    let db = store(&dir).expect("v15 manual catalogue preserved in v16");
    let actual = db.portable_catalog().expect("portable preserved");
    assert_eq!(actual.len(), 1);
    assert!(actual[0] == entry);
    let q = db
        .quarantine_catalogue(None, 50)
        .expect("new actual empty quarantine");
    assert!(q.rows.is_empty());
    assert_eq!(q.settings, QuarantineSettings::default());
    assert_eq!(q.accounting.items, 0);
}

#[test]
fn quarantine_durable_manifest_receipt_gap_and_retention_are_recorded_not_execution() {
    use rustyclear_domain::*;
    use std::sync::atomic::AtomicBool;
    let dir = fixture();
    let mut db = store(&dir).expect("isolated v16 fixture");
    let owner = UserSid::new("S-1-5-21-1-2-3-1001".into()).expect("synthetic owner");
    let mut app = application();
    app.scope = ApplicationScope::User(owner.clone());
    app.identity = IdentityKey::Arp {
        hive: RegistryHive::User(owner.clone()),
        view: RegistryView::Shared,
        key: WindowsText::new("fixture".encode_utf16().collect()).expect("fixture key"),
    };
    db.put_application(&app)
        .expect("fixture application metadata only");
    let begin_object = |db: &mut Store, original: ObjectRef| {
        let plan = Plan::new(
            PlanId::new(),
            PlanRevision::new(1).expect("revision"),
            app.id,
            app.scope.clone(),
            PlanMode::Advanced,
            time(1),
            time(100),
            vec![PlanStep {
                index: 0,
                action: PlanAction::BackUp,
                target: PlanTarget::Object(original),
                preconditions: vec![
                    Precondition::ScopeVerified,
                    Precondition::IdentityRevalidated,
                    Precondition::ProtectionChecked,
                    Precondition::ConfirmationBoundToRevision,
                ],
            }],
        )
        .expect("synthetic non-preview plan");
        db.insert_plan(&plan).expect("record only");
        let op =
            OperationHeader::new(OperationId::new(), &plan, time(2)).expect("operation metadata");
        db.begin_operation(&op).expect("durable journal only");
        for (status, at) in [
            (OperationStatus::Preparing, 3),
            (OperationStatus::AwaitingConfirmation, 4),
            (OperationStatus::BackingUp, 5),
        ] {
            db.transition_operation(op.id(), status, time(at))
                .expect("record phase only");
        }
        let key = StepKey {
            operation_id: op.id(),
            step_index: 0,
            attempt: NonZeroU32::MIN,
        };
        db.record_intent(&StepIntent {
            key,
            recorded_at: time(6),
        })
        .expect("durable backup step intent; no source effect");
        key
    };
    let begin = |db: &mut Store, bytes: u64, code: u8, known_sha256: Option<[u8; 32]>| {
        let original = ObjectRef {
            id: ObjectId::new(),
            location: ObjectLocation::File {
                path: WindowsText::new(
                    format!(r"D:\Fixture\sample-{code}.bin")
                        .encode_utf16()
                        .collect(),
                )
                .expect("synthetic original, never opened"),
                identity: Some(FileIdentity {
                    volume_serial: 3,
                    file_id: [code; 16],
                }),
                owner_sid: Some(owner.clone()),
            },
            snapshot: ObjectSnapshot {
                observed_at: time(1),
                logical_bytes: Some(bytes),
                allocated_bytes: None,
                content_sha256: known_sha256,
            },
        };
        begin_object(db, original)
    };
    let legacy = begin(&mut db, 128, 1, None);
    drop(db);
    {
        let conn =
            rusqlite::Connection::open(dir.path().join("state.sqlite3")).expect("isolated v15");
        schema::configure(&conn).expect("fixture config");
        conn.execute_batch("DROP TABLE manual_snapshot_sessions; DROP TABLE quarantine_copy_attempts; DROP TABLE package_removal_attempts; DROP TABLE package_operation_applications; DROP TABLE standard_uninstall_attempts; DROP TABLE package_family_data_reports; DROP TABLE package_dependency_reports; DROP TABLE package_entries; DROP TABLE package_identities; DROP TABLE package_catalog_state; DROP TABLE quarantine_registry_events; DROP TABLE quarantine_file_events; DROP TABLE quarantine_events; DROP TABLE quarantine_receipts; DROP TABLE quarantine_manifests; DROP TABLE quarantine_preferences; PRAGMA user_version=15;").expect("actual legacy unresolved BackUp step without manifest");
    }
    let mut db = store(&dir).expect("v15 to v16");
    let page = db
        .quarantine_catalogue(None, 50)
        .expect("actual empty catalogue no invented manifest");
    assert!(page.rows.is_empty());
    assert_eq!(page.accounting.items, 0);
    assert_eq!(page.settings, QuarantineSettings::default());
    assert!(
        page.gaps
            .rows
            .iter()
            .any(|gap| gap.step == legacy && gap.legacy)
    );
    assert!(
        db.fixture_quarantine_manifest(legacy, time(7)).is_err(),
        "legacy not adopted"
    );
    let key = begin(&mut db, 128, 2, None);
    let page = db.quarantine_catalogue(None, 50).expect("actual gap");
    assert!(
        page.gaps
            .rows
            .iter()
            .any(|gap| gap.step == key && !gap.legacy)
    );
    let pending = db
        .fixture_quarantine_manifest(key, time(7))
        .expect("exact unresolved backup durable manifest");
    assert_eq!(
        (pending.revision, pending.status, pending.source),
        (
            1,
            QuarantineStatus::PendingVerification,
            QuarantineSourceDisposition::NotAttempted
        )
    );
    assert!(pending.receipt.is_none());
    assert!(db.fixture_quarantine_manifest(key, time(7)).is_err());
    assert!(
        db.quarantine_inspection_receipt(pending.manifest.id, 1)
            .expect("no native lookup without receipt")
            .is_none()
    );
    assert!(matches!(
        db.save_quarantine_settings(
            1,
            QuarantineRetention::Days7,
            QuarantineQuota::MiB512,
            &AtomicBool::new(true)
        ),
        Err(StorageError::QuarantineCancelled)
    ));
    let settings = db
        .save_quarantine_settings(
            1,
            QuarantineRetention::Days7,
            QuarantineQuota::MiB512,
            &AtomicBool::new(false),
        )
        .expect("future settings");
    assert_eq!(settings.revision, 2);
    assert!(
        db.save_quarantine_settings(
            1,
            QuarantineRetention::Forever,
            QuarantineQuota::GiB10,
            &AtomicBool::new(false)
        )
        .is_err()
    );
    let too_large = begin(&mut db, MAX_QUARANTINE_PAYLOAD_BYTES, 3, None);
    assert!(
        db.fixture_quarantine_manifest(too_large, time(7)).is_err(),
        "pending reserves quota, no eviction"
    );
    let receipt = QuarantinePayloadReceipt {
        backup_ref: pending.manifest.backup_ref,
        vault_identity: FileIdentity {
            volume_serial: 4,
            file_id: [11; 16],
        },
        payload_identity: FileIdentity {
            volume_serial: 4,
            file_id: [12; 16],
        },
        bytes: 128,
        payload_last_write: 1,
        sha256: [5; 32],
        verified_at: time(8),
        metadata: QuarantineMetadataStatus::Unavailable,
    };
    let mut incorrect = receipt.clone();
    incorrect.bytes = 127;
    assert!(
        db.fixture_quarantine_receipt(pending.manifest.id, 1, &incorrect)
            .is_err()
    );
    let mut invalid_stamp = receipt.clone();
    invalid_stamp.payload_last_write = 0;
    assert!(
        db.fixture_quarantine_receipt(pending.manifest.id, 1, &invalid_stamp)
            .is_err()
    );
    let verified = db
        .fixture_quarantine_receipt(pending.manifest.id, 1, &receipt)
        .expect("private synthetic actual receipt fields, no native effect");
    assert_eq!(verified.status, QuarantineStatus::Verified);
    let current_detail = db
        .quarantine_detail(pending.manifest.id)
        .expect("recorded receipt before outcome");
    assert!(current_detail.entry.journal_unresolved);
    assert_eq!(
        current_detail.entry.expiry,
        crate::QuarantineExpiryStatus::BlockedUnresolved
    );
    assert_eq!(verified.source, QuarantineSourceDisposition::NotAttempted);
    assert_eq!(verified.manifest.retention, QuarantineRetention::Days30);
    assert_eq!(
        verified.expires_at().expect("expiry"),
        QuarantineRetention::Days30
            .expires_at(time(8))
            .expect("date from receipt")
    );
    assert!(
        db.fixture_quarantine_receipt(pending.manifest.id, 2, &receipt)
            .is_err()
    );
    assert!(
        db.quarantine_inspection_receipt(pending.manifest.id, 1)
            .is_err()
    );
    let material = db
        .quarantine_inspection_receipt(pending.manifest.id, 2)
        .expect("exact receipt")
        .expect("receipt");
    assert!(material.receipt() == &receipt && material.owner() == &owner);
    assert!(material.matches_record(&verified));
    let mut other_owner_record = verified.clone();
    other_owner_record.manifest.scope = ApplicationScope::User(
        UserSid::new("S-1-5-21-1-2-3-1002".into()).expect("different synthetic owner"),
    );
    assert!(!material.matches_record(&other_owner_record));
    assert_eq!(
        verified.assess_artifact(Some(QuarantineArtifactObservation::BytesMatched)),
        QuarantineRecoveryAssessment::RecordedBytesMatched
    );
    assert_eq!(
        verified.assess_artifact(Some(QuarantineArtifactObservation::DigestMismatch)),
        QuarantineRecoveryAssessment::BackupMissingOrChanged
    );
    assert_eq!(
        db.quarantine_detail(pending.manifest.id)
            .expect("no inspection promotion")
            .entry
            .record
            .revision,
        2
    );
    db.record_outcome(&StepOutcome {
        key,
        recorded_at: time(9),
        disposition: StepDisposition::Uncertain {
            failure: OperationFailure {
                kind: FailureKind::Unknown,
                code: None,
                stage: FailureStage::BackingUp,
            },
        },
    })
    .expect("synthetic actual durable ambiguity");
    let uncertain = db
        .fixture_quarantine_uncertainty(pending.manifest.id, 2, time(10))
        .expect("historical receipt retained, source unknown");
    assert_eq!(
        (uncertain.status, uncertain.source),
        (
            QuarantineStatus::NeedsReconciliation,
            QuarantineSourceDisposition::Unknown
        )
    );
    assert!(uncertain.receipt.as_ref() == Some(&receipt));
    drop(db);
    let mut db = store(&dir).expect("reopen quarantine catalogue");
    let page = db.quarantine_catalogue(None, 1).expect("record page");
    assert_eq!(
        (
            page.accounting.items,
            page.accounting.reserved_bytes,
            page.accounting.recorded_backup_bytes,
            page.accounting.needs_reconciliation
        ),
        (1, 128, 128, 1)
    );
    assert_eq!(
        page.rows[0].expiry,
        crate::QuarantineExpiryStatus::BlockedUnresolved
    );
    let detail = db
        .quarantine_detail(pending.manifest.id)
        .expect("immutable manifest receipt event chain");
    assert!(detail.entry.record == uncertain);
    assert_eq!(detail.events.len(), 3);
    assert_eq!(
        detail.events[2].kind,
        QuarantineEventKind::NeedsReconciliation
    );
    assert!(
        page.gaps
            .rows
            .iter()
            .any(|gap| gap.step == too_large && !gap.legacy)
    );

    // B: separate actual local journal records from synthetic bytes and typed
    // metadata only. The independently ignored native file fixture does not
    // hand its receipt to this Store test.
    use sha2::{Digest, Sha256};
    let payload = b"controlled synthetic copy fixture";
    let bytes = payload.len() as u64;
    let digest: [u8; 32] = Sha256::digest(payload).into();
    let copied = |db: &mut Store, code: u8| {
        let key = begin(db, bytes, code, Some(digest));
        let pending = db
            .fixture_quarantine_manifest(key, time(7))
            .expect("durable manifest before copy model");
        let receipt = QuarantinePayloadReceipt {
            backup_ref: pending.manifest.backup_ref,
            vault_identity: FileIdentity {
                volume_serial: 3,
                file_id: [20; 16],
            },
            payload_identity: FileIdentity {
                volume_serial: 3,
                file_id: [code + 20; 16],
            },
            bytes,
            payload_last_write: 1,
            sha256: digest,
            verified_at: time(8),
            metadata: QuarantineMetadataStatus::Unavailable,
        };
        let record = db
            .fixture_quarantine_receipt(pending.manifest.id, 1, &receipt)
            .expect("synthetic committed copy receipt");
        let source = QuarantineFileSourceSample {
            identity: FileIdentity {
                volume_serial: 3,
                file_id: [code; 16],
            },
            bytes,
            last_write: 2,
            sha256: digest,
            observed_at: time(9),
        };
        assert!(
            db.fixture_file_source_sample(record.manifest.id, 2, &source, time(10))
                .is_err(),
            "receipt alone does not establish completed BackUp outcome"
        );
        db.record_outcome(&StepOutcome {
            key,
            recorded_at: time(10),
            disposition: StepDisposition::Completed {
                change: KnownChange::Changed,
            },
        })
        .expect("actual durable copy-step outcome; no original effect");
        (record, source)
    };
    let (first_copy, first_source) = copied(&mut db, 4);
    // Nonempty v16 -> v17: existing receipt and ambiguous records remain
    // real, but no source/restore evidence is invented during migration.
    drop(db);
    {
        let conn = rusqlite::Connection::open(dir.path().join("state.sqlite3"))
            .expect("controlled v16 migration");
        schema::configure(&conn).expect("fixture config");
        conn.execute_batch("DROP TABLE manual_snapshot_sessions; DROP TABLE quarantine_copy_attempts; DROP TABLE package_removal_attempts; DROP TABLE package_operation_applications; DROP TABLE standard_uninstall_attempts; DROP TABLE package_family_data_reports; DROP TABLE package_dependency_reports; DROP TABLE package_entries; DROP TABLE package_identities; DROP TABLE package_catalog_state; DROP TABLE quarantine_registry_events; DROP TABLE quarantine_file_events; PRAGMA user_version=16;")
            .expect("actual nonempty v16");
    }
    let mut db = store(&dir).expect("actual v16 to v17");
    let legacy_copy_detail = db
        .quarantine_detail(first_copy.manifest.id)
        .expect("previous receipt preserved");
    assert!(
        legacy_copy_detail.entry.record == first_copy
            && legacy_copy_detail.file_lifecycle.is_none()
    );
    let mut wrong = first_source.clone();
    wrong.sha256 = [0; 32];
    assert!(
        db.fixture_file_source_sample(first_copy.manifest.id, 2, &wrong, time(11))
            .is_err()
    );
    let observed = db
        .fixture_file_source_sample(first_copy.manifest.id, 2, &first_source, time(11))
        .expect("historical source sample");
    let mut conflicting_original = first_copy.clone();
    conflicting_original
        .manifest
        .original
        .snapshot
        .content_sha256 = Some([0; 32]);
    assert!(observed.validate_against(&conflicting_original).is_err());
    let mut future_original = first_copy.clone();
    future_original.manifest.original.snapshot.observed_at = time(10);
    assert!(observed.validate_against(&future_original).is_err());
    assert!(
        db.fixture_file_source_sample(first_copy.manifest.id, 2, &first_source, time(11))
            .is_err()
    );
    let pending_restore = db
        .fixture_restore_copy_intent(first_copy.manifest.id, 2, time(12))
        .expect("durable separate copy intent before effect model");
    assert!(pending_restore.restore_unresolved());
    drop(db);
    let mut db = store(&dir).expect("restart after intent, no outcome");
    let interrupted = db
        .quarantine_detail(first_copy.manifest.id)
        .expect("no replay after restart");
    assert!(!interrupted.entry.journal_unresolved && interrupted.entry.restore_unresolved);
    assert_eq!(
        interrupted.entry.expiry,
        crate::QuarantineExpiryStatus::BlockedUnresolved
    );
    assert!(interrupted.file_lifecycle.as_ref() == Some(&pending_restore));
    assert!(
        db.fixture_restore_copy_intent(first_copy.manifest.id, 2, time(13))
            .is_err(),
        "no repeated intent"
    );
    let pending_intent = pending_restore
        .restore_intent
        .expect("actual recorded intent");
    let uncertain_restore = QuarantineRestoreCopyOutcome {
        intent_id: pending_intent.id,
        backup_ref: pending_intent.backup_ref,
        recorded_at: time(14),
        disposition: QuarantineRestoreCopyDisposition::Uncertain,
    };
    db.fixture_restore_copy_outcome(first_copy.manifest.id, 2, &uncertain_restore)
        .expect("record actual uncertainty model");
    let unknown = db
        .quarantine_detail(first_copy.manifest.id)
        .expect("uncertainty persisted");
    assert!(unknown.entry.restore_unresolved && unknown.entry.record == first_copy);
    assert_eq!(
        unknown.entry.expiry,
        crate::QuarantineExpiryStatus::BlockedUnresolved
    );
    assert!(
        db.fixture_restore_copy_outcome(first_copy.manifest.id, 2, &uncertain_restore)
            .is_err()
    );

    for code in [5, 6] {
        let (record, source) = copied(&mut db, code);
        db.fixture_file_source_sample(record.manifest.id, 2, &source, time(11))
            .expect("sample after outcome");
        let life = db
            .fixture_restore_copy_intent(record.manifest.id, 2, time(12))
            .expect("separate create-new copy intent");
        let intent = life.restore_intent.expect("intent");
        let disposition = if code == 5 {
            QuarantineRestoreCopyDisposition::SkippedConflict
        } else {
            QuarantineRestoreCopyDisposition::VerifiedNewCopy {
                identity: FileIdentity {
                    volume_serial: 3,
                    file_id: [code + 40; 16],
                },
                bytes,
                last_write: 3,
                sha256: digest,
                verified_at: time(13),
            }
        };
        let outcome = QuarantineRestoreCopyOutcome {
            intent_id: intent.id,
            backup_ref: intent.backup_ref,
            recorded_at: time(14),
            disposition,
        };
        let mut wrong = outcome.clone();
        wrong.intent_id = uuid::Uuid::nil();
        assert!(
            db.fixture_restore_copy_outcome(record.manifest.id, 2, &wrong)
                .is_err()
        );
        if code == 6 {
            let mut wrong = outcome.clone();
            if let QuarantineRestoreCopyDisposition::VerifiedNewCopy { identity, .. } =
                &mut wrong.disposition
            {
                *identity = source.identity;
            }
            assert!(
                db.fixture_restore_copy_outcome(record.manifest.id, 2, &wrong)
                    .is_err(),
                "never restore over original identity"
            );
        }
        let finalized = db
            .fixture_restore_copy_outcome(record.manifest.id, 2, &outcome)
            .expect("record synthetic typed outcome once");
        assert!(!finalized.restore_unresolved());
        assert_eq!(finalized.latest_recorded_at(), time(14));
        let actual = db
            .quarantine_detail(record.manifest.id)
            .expect("actual recorded history");
        assert!(actual.entry.record == record && actual.file_lifecycle == Some(finalized));
        assert!(!actual.entry.restore_unresolved && !actual.entry.journal_unresolved);
        assert_eq!(
            actual.entry.record.restore_result,
            RestoreResult::NotAttempted,
            "separate copy is not restoring original"
        );
    }
    drop(db);
    let db = store(&dir).expect("reopen copy event history");
    let page = db
        .quarantine_catalogue(None, 100)
        .expect("real bounded records");
    assert_eq!(page.accounting.items, 4);
    assert_eq!(page.accounting.reserved_bytes, 128 + 3 * bytes);
    assert_eq!(page.accounting.recorded_backup_bytes, 128 + 3 * bytes);
    assert!(
        page.rows
            .iter()
            .any(|row| row.record.manifest.id == first_copy.manifest.id
                && row.restore_unresolved
                && !row.journal_unresolved)
    );

    // C: actual separate SQLite registry lifecycle with strictly synthetic
    // raw bytes. The native private application hive is independently tested
    // and does not stand for a live HKCU/HKLM/view restoration here.
    let registry_copy =
        |db: &mut Store, code: u8, value: RegistryValueName, value_type: u32, raw: &[u8]| {
            let bytes = raw.len() as u64;
            let sha256: [u8; 32] = Sha256::digest(raw).into();
            let hive = RegistryHive::User(owner.clone());
            let view = RegistryView::Shared;
            let key = WindowsText::new(
                format!(r"Software\Fixture\Source{code}")
                    .encode_utf16()
                    .collect(),
            )
            .expect("synthetic key only");
            let object = ObjectRef {
                id: ObjectId::new(),
                location: ObjectLocation::RegistryValue {
                    hive: hive.clone(),
                    view,
                    key: key.clone(),
                    value: value.clone(),
                    value_type,
                },
                snapshot: ObjectSnapshot {
                    observed_at: time(1),
                    logical_bytes: Some(bytes),
                    allocated_bytes: None,
                    content_sha256: Some(sha256),
                },
            };
            let step = begin_object(db, object);
            let pending = db
                .fixture_quarantine_manifest(step, time(7))
                .expect("durable registry manifest before copy model");
            let receipt = QuarantinePayloadReceipt {
                backup_ref: pending.manifest.backup_ref,
                vault_identity: FileIdentity {
                    volume_serial: 3,
                    file_id: [60; 16],
                },
                payload_identity: FileIdentity {
                    volume_serial: 3,
                    file_id: [code + 60; 16],
                },
                bytes,
                payload_last_write: 1,
                sha256,
                verified_at: time(8),
                metadata: QuarantineMetadataStatus::Unavailable,
            };
            let record = db
                .fixture_quarantine_receipt(pending.manifest.id, 1, &receipt)
                .expect("synthetic opaque raw-byte receipt");
            let source = QuarantineRegistrySourceSample {
                hive,
                view,
                key,
                value,
                value_type,
                bytes,
                sha256,
                observed_at: time(9),
            };
            assert!(
                db.fixture_registry_source_sample(record.manifest.id, 2, &source, time(11))
                    .is_err(),
                "receipt alone not completed BackUp"
            );
            db.record_outcome(&StepOutcome {
                key: step,
                recorded_at: time(10),
                disposition: StepDisposition::Completed {
                    change: KnownChange::Changed,
                },
            })
            .expect("durable synthetic copy outcome, no source modification");
            (record, source)
        };
    let mut db = db;
    let (registry_first, default_source) =
        registry_copy(&mut db, 7, RegistryValueName::Default, 3, &[]);
    // Nonempty v17 migration preserves the actual prior file lifecycle and
    // exact registry receipt without inventing a registry sample or outcome.
    drop(db);
    {
        let conn = rusqlite::Connection::open(dir.path().join("state.sqlite3"))
            .expect("controlled v17 migration");
        schema::configure(&conn).expect("fixture config");
        conn.execute_batch("DROP TABLE manual_snapshot_sessions; DROP TABLE quarantine_copy_attempts; DROP TABLE package_removal_attempts; DROP TABLE package_operation_applications; DROP TABLE standard_uninstall_attempts; DROP TABLE package_family_data_reports; DROP TABLE package_dependency_reports; DROP TABLE package_entries; DROP TABLE package_identities; DROP TABLE package_catalog_state; DROP TABLE quarantine_registry_events; PRAGMA user_version=17;")
            .expect("actual nonempty v17");
    }
    let mut db = store(&dir).expect("actual v17 to v18");
    let detail = db
        .quarantine_detail(registry_first.manifest.id)
        .expect("registry base preserved");
    assert!(
        detail.entry.record == registry_first
            && detail.registry_lifecycle.is_none()
            && detail.file_lifecycle.is_none()
    );
    assert!(
        db.quarantine_detail(first_copy.manifest.id)
            .expect("file lifecycle preserved")
            .entry
            .restore_unresolved
    );
    let mut wrong = default_source.clone();
    wrong.view = RegistryView::View32;
    assert!(
        db.fixture_registry_source_sample(registry_first.manifest.id, 2, &wrong, time(11))
            .is_err()
    );
    wrong = default_source.clone();
    wrong.value_type = 1;
    assert!(
        db.fixture_registry_source_sample(registry_first.manifest.id, 2, &wrong, time(11))
            .is_err()
    );
    wrong = default_source.clone();
    wrong.sha256 = [0; 32];
    assert!(
        db.fixture_registry_source_sample(registry_first.manifest.id, 2, &wrong, time(11))
            .is_err()
    );
    db.fixture_registry_source_sample(registry_first.manifest.id, 2, &default_source, time(11))
        .expect("exact default zero byte historical sample");
    let life = db
        .fixture_restore_registry_intent(registry_first.manifest.id, 2, time(12))
        .expect("durable separate-subkey intent");
    assert!(life.restore_unresolved());
    drop(db);
    let mut db = store(&dir).expect("reopen after registry copy intent before outcome");
    let detail = db
        .quarantine_detail(registry_first.manifest.id)
        .expect("actual pending separate-subkey intent");
    assert!(
        detail.entry.restore_unresolved
            && !detail.entry.journal_unresolved
            && detail.registry_lifecycle.as_ref() == Some(&life)
    );
    assert_eq!(
        detail.entry.expiry,
        crate::QuarantineExpiryStatus::BlockedUnresolved
    );
    assert!(
        db.fixture_restore_registry_intent(registry_first.manifest.id, 2, time(13))
            .is_err(),
        "no repeat"
    );
    let intent = life.restore_intent.expect("recorded intent");
    let outcome = QuarantineRestoreRegistryOutcome {
        intent_id: intent.id,
        backup_ref: intent.backup_ref,
        recorded_at: time(14),
        disposition: QuarantineRestoreRegistryDisposition::Uncertain,
    };
    db.fixture_restore_registry_outcome(registry_first.manifest.id, 2, &outcome)
        .expect("actual uncertainty retained");
    let result = db
        .quarantine_detail(registry_first.manifest.id)
        .expect("actual uncertainty");
    assert!(result.entry.restore_unresolved && result.entry.record == registry_first);
    assert_eq!(
        result.entry.expiry,
        crate::QuarantineExpiryStatus::BlockedUnresolved
    );
    assert!(
        db.fixture_restore_registry_outcome(registry_first.manifest.id, 2, &outcome)
            .is_err()
    );
    for (code, value_type, raw) in [(8, 4, &[1, 2, 3, 4][..]), (9, 0x8000, &[0, 255, 1, 0][..])] {
        let name = RegistryValueName::Named(
            WindowsText::new(r"Synthetic\Named".encode_utf16().collect()).expect("synthetic name"),
        );
        let (record, source) = registry_copy(&mut db, code, name, value_type, raw);
        let mut wrong_name = source.clone();
        wrong_name.value = RegistryValueName::Named(
            WindowsText::new("Named".encode_utf16().collect()).expect("different literal name"),
        );
        assert!(
            db.fixture_registry_source_sample(record.manifest.id, 2, &wrong_name, time(11))
                .is_err(),
            "backslash is part of the exact value name"
        );
        db.fixture_registry_source_sample(record.manifest.id, 2, &source, time(11))
            .expect("named typed source sample");
        let intent = db
            .fixture_restore_registry_intent(record.manifest.id, 2, time(12))
            .expect("new separate-subkey intent")
            .restore_intent
            .expect("recorded");
        let disposition = if code == 8 {
            QuarantineRestoreRegistryDisposition::SkippedConflict
        } else {
            QuarantineRestoreRegistryDisposition::VerifiedNewValue {
                value: source.value.clone(),
                value_type: source.value_type,
                bytes: source.bytes,
                sha256: source.sha256,
                verified_at: time(13),
            }
        };
        let outcome = QuarantineRestoreRegistryOutcome {
            intent_id: intent.id,
            backup_ref: intent.backup_ref,
            recorded_at: time(14),
            disposition,
        };
        let mut wrong = outcome.clone();
        wrong.intent_id = uuid::Uuid::nil();
        assert!(
            db.fixture_restore_registry_outcome(record.manifest.id, 2, &wrong)
                .is_err()
        );
        if code == 9 {
            let mut wrong = outcome.clone();
            if let QuarantineRestoreRegistryDisposition::VerifiedNewValue { value, .. } =
                &mut wrong.disposition
            {
                *value = RegistryValueName::Default;
            }
            assert!(
                db.fixture_restore_registry_outcome(record.manifest.id, 2, &wrong)
                    .is_err()
            );
        }
        let final_life = db
            .fixture_restore_registry_outcome(record.manifest.id, 2, &outcome)
            .expect("actual synthetic outcome once");
        assert!(!final_life.restore_unresolved() && final_life.latest_recorded_at() == time(14));
        let detail = db
            .quarantine_detail(record.manifest.id)
            .expect("actual separate outcome");
        assert!(detail.entry.record == record && detail.registry_lifecycle == Some(final_life));
        assert!(!detail.entry.restore_unresolved && detail.file_lifecycle.is_none());
        assert_eq!(
            detail.entry.record.restore_result,
            RestoreResult::NotAttempted
        );
    }
    drop(db);
    let db = store(&dir).expect("reopen actual v18 history");
    let page = db
        .quarantine_catalogue(None, 100)
        .expect("actual bounded combined catalogue");
    assert_eq!(page.accounting.items, 7);
    assert_eq!(page.accounting.reserved_bytes, 128 + 3 * bytes + 8);
    assert_eq!(page.accounting.recorded_backup_bytes, 128 + 3 * bytes + 8);
    assert!(
        page.rows
            .iter()
            .any(|row| row.record.manifest.id == registry_first.manifest.id
                && row.restore_unresolved
                && !row.journal_unresolved)
    );
    assert!(
        page.rows
            .iter()
            .any(|row| row.record.manifest.id == first_copy.manifest.id && row.restore_unresolved)
    );

    // D: read-only actual BackUp worklist over the durable records above,
    // including gaps after a recorded completed copy, known no-copy outcomes,
    // and filtered non-backup rows. No default filesystem check or replay.
    use crate::{
        RecoveryArtifactEvidence, RecoveryRestoreEvidence, RecoveryReviewReason as Reason,
        RecoverySourceEvidence,
    };
    let mut db = db;
    let review_id = OperationId::parse_str("00000000-0000-0000-0000-000000000001")
        .expect("first canonical nonnil operation id");
    let review_plan = Plan::new(
        PlanId::new(),
        PlanRevision::new(1).expect("rev"),
        app.id,
        app.scope.clone(),
        PlanMode::DryRun,
        time(1),
        time(100),
        vec![PlanStep {
            index: 0,
            action: PlanAction::Review,
            target: PlanTarget::Application(app.id),
            preconditions: vec![],
        }],
    )
    .expect("read-only synthetic operation");
    db.insert_plan(&review_plan).expect("review plan");
    let review = OperationHeader::new(review_id, &review_plan, time(2)).expect("review header");
    db.begin_operation(&review)
        .expect("actual non-backup record");
    db.transition_operation(review_id, OperationStatus::Preparing, time(3))
        .expect("prepare");
    db.record_intent(&StepIntent {
        key: StepKey {
            operation_id: review_id,
            step_index: 0,
            attempt: NonZeroU32::MIN,
        },
        recorded_at: time(4),
    })
    .expect("actual filtered step");
    assert!(db.quarantine_recovery_worklist(None, 0).is_err());
    assert!(db.quarantine_recovery_worklist(None, 101).is_err());
    let first = db
        .quarantine_recovery_worklist(None, 1)
        .expect("empty filtered page can continue");
    assert!(first.rows.is_empty());
    assert_eq!(first.examined, 1);
    let cursor = first
        .next
        .expect("actual continuation over examined record");
    assert_eq!(cursor.operation_id, review_id);
    // Real appended outcome changes the consistent page stamp.
    db.record_outcome(&StepOutcome {
        key: too_large,
        recorded_at: time(9),
        disposition: StepDisposition::Completed {
            change: KnownChange::Changed,
        },
    })
    .expect("recorded copy changed without manifest, not an actual effect");
    assert!(matches!(
        db.quarantine_recovery_worklist(Some(cursor), 1),
        Err(StorageError::Conflict("recovery worklist changed"))
    ));
    let skipped = begin(&mut db, 128, 10, None);
    db.record_outcome(&StepOutcome {
        key: skipped,
        recorded_at: time(9),
        disposition: StepDisposition::Skipped {
            reason: SkipReason::NotConfirmed,
        },
    })
    .expect("no copy recorded");
    let mut cursor = None;
    let mut seen = Vec::new();
    let mut scanned = 0;
    let mut stamp = None;
    loop {
        let page = db
            .quarantine_recovery_worklist(cursor, 2)
            .expect("actual examined keyset page");
        assert!(page.examined <= 2);
        assert!(stamp.is_none_or(|value| value == page.stamp));
        stamp = Some(page.stamp);
        scanned += page.examined;
        for row in page.rows {
            assert!(
                !seen
                    .iter()
                    .any(|existing: &crate::RecoveryWorklistRow| existing.intent.key
                        == row.intent.key)
            );
            assert_eq!(row.artifact, RecoveryArtifactEvidence::NotChecked);
            assert_eq!(row.source, RecoverySourceEvidence::Unknown);
            seen.push(row);
        }
        cursor = page.next;
        if cursor.is_none() {
            break;
        }
        assert!(scanned <= 20);
    }
    assert_eq!(scanned, seen.len() as u32 + 1);
    let old = seen
        .iter()
        .find(|row| row.intent.key == legacy)
        .expect("legacy actual unresolved intent");
    assert!(old.legacy && old.outcome.is_none() && old.manifest.is_none());
    assert!(
        old.reasons.contains(&Reason::LegacyJournal)
            && old.reasons.contains(&Reason::BackupOutcomeMissing)
    );
    let no_manifest = seen
        .iter()
        .find(|row| row.intent.key == too_large)
        .expect("recorded completed copy proof gap");
    assert!(!no_manifest.legacy && no_manifest.manifest.is_none());
    assert_eq!(
        no_manifest.outcome.as_ref().map(|value| value.disposition),
        Some(StepDisposition::Completed {
            change: KnownChange::Changed
        })
    );
    assert!(
        no_manifest
            .reasons
            .contains(&Reason::MissingManifestForPossibleCopy)
    );
    let no_copy = seen
        .iter()
        .find(|row| row.intent.key == skipped)
        .expect("legitimate skipped step");
    assert!(no_copy.manifest.is_none() && no_copy.reasons.is_empty());
    let recorded = seen
        .iter()
        .find(|row| row.intent.key == key)
        .expect("actual uncertain backup with receipt");
    assert!(
        recorded
            .manifest
            .is_some_and(|value| value.receipt_recorded)
    );
    assert!(
        recorded
            .reasons
            .contains(&Reason::BackupOutcomeRequiresReconciliation)
    );
    assert!(recorded.reasons.contains(&Reason::RecordedReconciliation));
    for id in [first_copy.manifest.id, registry_first.manifest.id] {
        let row = seen
            .iter()
            .find(|row| row.manifest.is_some_and(|manifest| manifest.id == id))
            .expect("actual separate-copy uncertainty");
        assert_eq!(row.restore, RecoveryRestoreEvidence::Uncertain);
        assert!(row.reasons.contains(&Reason::RestoreOutcomeUncertain));
        assert!(
            !row.reasons
                .contains(&Reason::BackupOutcomeRequiresReconciliation)
        );
    }
}

#[test]
fn separate_packages_migrate_bind_owner_retain_exact_instance_ids_and_reopen() {
    use rustyclear_domain::*;
    use std::sync::atomic::AtomicBool;
    let dir = fixture();
    let mut db = store(&dir).expect("isolated package catalogue fixture");
    let old_app = application();
    db.put_application(&old_app)
        .expect("nonempty older application");
    db.save_theme(ThemePreference::Dark)
        .expect("prior settings");
    drop(db);
    {
        let conn = rusqlite::Connection::open(dir.path().join("state.sqlite3"))
            .expect("synthetic previous database");
        schema::configure(&conn).expect("fixture config");
        conn.execute_batch("DROP TABLE manual_snapshot_sessions; DROP TABLE quarantine_copy_attempts; DROP TABLE package_removal_attempts; DROP TABLE package_operation_applications; DROP TABLE standard_uninstall_attempts; DROP TABLE package_family_data_reports; DROP TABLE package_dependency_reports; DROP TABLE package_entries; DROP TABLE package_identities; DROP TABLE package_catalog_state; PRAGMA user_version=18;").expect("exact nonempty v18");
    }
    let mut db = store(&dir).expect("actual v18 through v21");
    assert_eq!(
        db.load_application(old_app.id).expect("preserved app"),
        Some(old_app)
    );
    assert_eq!(
        db.load_theme().expect("prior settings"),
        ThemePreference::Dark
    );
    let owner = UserSid::new("S-1-5-21-1-2-3-1001".into()).expect("synthetic owner");
    let other = UserSid::new("S-1-5-21-1-2-3-1002".into()).expect("different synthetic owner");
    assert!(
        db.fixture_load_package_catalogue(&owner)
            .expect("empty view")
            .is_none()
    );
    let observation = |name: &str, version: u16, location: bool| PackageObservation {
        metadata: PackageMetadata {
            identity: PackageIdentity {
                full_name: format!("{name}_{version}.0.0.0_x64__0123456789abc"),
                family_name: format!("{name}_0123456789abc"),
                name: name.into(),
            },
            version: Some(PackageVersion {
                major: version,
                minor: 0,
                build: 0,
                revision: 0,
            }),
            architecture: PackageArchitecture::X64,
            publisher: Some("CN=Fixture".into()),
            framework: Some(false),
            resource: Some(false),
            bundle: Some(false),
            optional: Some(false),
            development: Some(false),
            signature: PackageSignatureKind::Store,
            status_ok: Some(true),
            location: if location {
                PackageLocationStatus::ReportedAtScan
            } else {
                PackageLocationStatus::Unavailable
            },
        },
        install_location: location.then(|| {
            WindowsText::new(r"C:\Fixture\NeverPersistThisPath".encode_utf16().collect())
                .expect("synthetic path only")
        }),
    };
    let scan = |owner: UserSid,
                rows: Vec<PackageObservation>,
                status: PackageScanStatus,
                started: i64,
                finished: i64,
                skipped: u32,
                issues: u32| {
        let emitted = rows.len() as u32;
        let unknown_fields = rows.iter().map(|row| row.metadata.unknown_fields()).sum();
        PackageScanResult {
            summary: PackageScanSummary {
                id: PackageScanId::new(),
                owner: Some(owner),
                started_at: Some(time(started)),
                finished_at: Some(time(finished)),
                status,
                examined: emitted + skipped,
                emitted,
                duplicates: 0,
                conflicting_observations: 0,
                skipped,
                issues,
                unknown_fields,
            },
            observations: rows,
        }
    };
    let mut protected = observation("Fixture.Framework", 1, true);
    protected.metadata.framework = Some(true);
    let first = scan(
        owner.clone(),
        vec![
            observation("Fixture.App", 1, true),
            observation("Fixture.App", 2, true),
            protected,
        ],
        PackageScanStatus::Complete,
        10,
        11,
        0,
        0,
    );
    let cancel = AtomicBool::new(false);
    let snapshot = db
        .fixture_commit_package_scan(
            owner.clone(),
            &first,
            None,
            time(12),
            owner.clone(),
            &cancel,
        )
        .expect("actual first metadata snapshot");
    assert_eq!(snapshot.revision, 1);
    let first_id = snapshot
        .rows
        .iter()
        .find(|row| row.metadata.version.is_some_and(|v| v.major == 1))
        .expect("first instance")
        .id;
    let second_id = snapshot
        .rows
        .iter()
        .find(|row| row.metadata.version.is_some_and(|v| v.major == 2))
        .expect("second exact version")
        .id;
    assert_ne!(first_id, second_id);
    assert!(db.fixture_load_package_catalogue(&other).is_err());
    let raw: Vec<u8> = db
        .connection
        .query_row(
            "SELECT metadata FROM package_entries WHERE id=?1",
            [first_id.to_string()],
            |r| r.get(0),
        )
        .expect("local fixture blob");
    let json = String::from_utf8(raw).expect("canonical metadata");
    assert!(!json.contains("NeverPersistThisPath") && !json.contains("install_location"));
    // Exercise a nonempty actual v19 -> v20 migration without inventing
    // dependency observations or disturbing the two exact version identities.
    drop(db);
    {
        let conn = rusqlite::Connection::open(dir.path().join("state.sqlite3"))
            .expect("synthetic previous package database");
        schema::configure(&conn).expect("fixture config");
        conn.execute_batch("DROP TABLE manual_snapshot_sessions; DROP TABLE quarantine_copy_attempts; DROP TABLE package_removal_attempts; DROP TABLE package_operation_applications; DROP TABLE standard_uninstall_attempts; DROP TABLE package_family_data_reports; DROP TABLE package_dependency_reports; PRAGMA user_version=19;")
            .expect("exact nonempty v19");
    }
    let mut db = store(&dir).expect("actual v19 -> v20");
    assert!(
        db.fixture_load_package_catalogue(&owner)
            .expect("preserved catalogue")
            .as_ref()
            == Some(&snapshot)
    );
    let target = PackageDependencyTarget {
        scan_id: snapshot.summary.id,
        catalogue_revision: snapshot.revision,
        selected_id: first_id,
    };
    assert!(
        db.fixture_load_package_dependencies(&owner, target)
            .expect("no fabricated graph")
            .is_none()
    );
    assert!(
        db.fixture_load_package_dependencies(&other, target)
            .is_err()
    );
    let anchor = db
        .fixture_prepare_package_dependencies(owner.clone(), target, time(12))
        .expect("exact selected scope");
    assert_eq!(anchor.expected_revision(), None);
    let mut graph = PackageDependencyNative {
        owner: Some(owner.clone()),
        head: Some(anchor.identity().clone()),
        started_at: Some(time(12)),
        finished_at: Some(time(13)),
        status: PackageDependencyStatus::Complete,
        first_examined: 4,
        second_examined: 4,
        first_duplicates: 1,
        second_duplicates: 1,
        related: vec![
            observation("fixture.app", 2, true).metadata.identity,
            observation("Fixture.Unmatched", 1, true).metadata.identity,
        ],
    };
    assert!(
        db.fixture_commit_package_dependencies(&anchor, &graph, time(14), other.clone(), &cancel)
            .is_err(),
        "final owner loss rolls back dependency report"
    );
    assert!(
        db.fixture_load_package_dependencies(&owner, target)
            .expect("still absent")
            .is_none()
    );
    graph.second_duplicates = 0;
    assert!(
        db.fixture_commit_package_dependencies(&anchor, &graph, time(14), owner.clone(), &cancel)
            .is_err(),
        "mismatching actual repeat count"
    );
    graph.second_duplicates = 1;
    let report = db
        .fixture_commit_package_dependencies(&anchor, &graph, time(14), owner.clone(), &cancel)
        .expect("actual synthetic direct report");
    assert_eq!(report.revision, 1);
    assert_eq!(report.known, vec![second_id]);
    assert_eq!(report.unmatched, 1);
    let raw: Vec<u8> = db
        .connection
        .query_row(
            "SELECT report FROM package_dependency_reports WHERE selected_id=?1",
            [first_id.to_string()],
            |row| row.get(0),
        )
        .expect("persisted bounded report");
    assert!(
        !String::from_utf8(raw)
            .expect("typed report bytes")
            .contains("Fixture.Unmatched")
    );
    assert!(
        db.fixture_commit_package_dependencies(&anchor, &graph, time(14), owner.clone(), &cancel)
            .is_err(),
        "report revision CAS"
    );
    drop(db);
    let mut db = store(&dir).expect("reopen exact dependency report");
    assert!(
        db.fixture_load_package_dependencies(&owner, target)
            .expect("historical exact report")
            .as_ref()
            == Some(&report)
    );
    let retry = db
        .fixture_prepare_package_dependencies(owner.clone(), target, time(14))
        .expect("same selected scope");
    assert_eq!(retry.expected_revision(), Some(1));
    graph.started_at = Some(time(14));
    graph.finished_at = Some(time(14));
    graph.first_examined = 1;
    graph.second_examined = 1;
    graph.first_duplicates = 0;
    graph.second_duplicates = 0;
    graph.related.clear();
    assert!(
        db.fixture_commit_package_dependencies(
            &retry,
            &graph,
            time(14),
            owner.clone(),
            &AtomicBool::new(true)
        )
        .is_err()
    );
    let empty = db
        .fixture_commit_package_dependencies(&retry, &graph, time(14), owner.clone(), &cancel)
        .expect("actual verified selected head only");
    assert!(empty.known.is_empty() && empty.unmatched == 0 && empty.revision == 2);

    // v20 -> v21: actual saved package entries and direct relation report
    // survive, without inventing a family-data report.
    drop(db);
    {
        let conn = rusqlite::Connection::open(dir.path().join("state.sqlite3"))
            .expect("synthetic previous package database");
        schema::configure(&conn).expect("fixture config");
        conn.execute_batch("DROP TABLE manual_snapshot_sessions; DROP TABLE quarantine_copy_attempts; DROP TABLE package_removal_attempts; DROP TABLE package_operation_applications; DROP TABLE standard_uninstall_attempts; DROP TABLE package_family_data_reports; PRAGMA user_version=20;")
            .expect("exact nonempty v20");
    }
    let mut db = store(&dir).expect("actual v20 -> v21");
    assert!(
        db.fixture_load_package_dependencies(&owner, target)
            .expect("preserved dependency report")
            .as_ref()
            == Some(&empty)
    );
    let source = PackageDataTarget {
        scan_id: snapshot.summary.id,
        catalogue_revision: snapshot.revision,
        selected_id: first_id,
    };
    let viewer = PackageDataTarget {
        selected_id: second_id,
        ..source
    };
    let scope = PackageDataScope {
        local_state: true,
        local_cache: true,
        ..Default::default()
    };
    assert!(
        db.fixture_load_package_family_data(&owner, viewer)
            .expect("no invented report")
            .is_none()
    );
    assert!(
        db.fixture_prepare_package_family_data(
            owner.clone(),
            source,
            PackageDataScope::default(),
            time(14)
        )
        .is_err()
    );
    let protected = snapshot
        .rows
        .iter()
        .find(|row| !row.metadata.family_data_eligible())
        .expect("actual protected metadata");
    assert!(matches!(
        db.fixture_prepare_package_family_data(
            owner.clone(),
            PackageDataTarget {
                selected_id: protected.id,
                ..source
            },
            scope,
            time(14)
        ),
        Err(StorageError::PackageDataIneligible)
    ));
    let anchor = db
        .fixture_prepare_package_family_data(owner.clone(), source, scope, time(14))
        .expect("exact eligible source");
    assert_eq!(anchor.expected_revision(), None);
    let sample = PortableCoverage {
        status: PortableCoverageStatus::Complete,
        entries_seen: 1,
        files: 1,
        directories: 0,
        skipped: 0,
        unique_files: 1,
        hardlinked_entries: 0,
        unknown_size_files: 0,
        issues: 0,
        logical_bytes: 10,
        allocated_bytes: 16,
    };
    let mut categories = PackageDataCategory::ALL.map(|category| PackageDataCategoryObservation {
        category,
        outcome: match category {
            PackageDataCategory::LocalState => PackageDataCategoryOutcome::Sampled(sample),
            PackageDataCategory::LocalCache => PackageDataCategoryOutcome::Absent,
            _ => PackageDataCategoryOutcome::NotRequested,
        },
    });
    let mut family = PackageDataNative {
        owner: Some(owner.clone()),
        head: Some(anchor.identity().clone()),
        head_flags: Some(0),
        scope,
        started_at: Some(time(14)),
        finished_at: Some(time(14)),
        status: PackageDataStatus::Observed,
        categories: Some(categories),
    };
    assert!(
        db.fixture_commit_package_family_data(&anchor, &family, time(14), other.clone(), &cancel)
            .is_err(),
        "final owner rollback"
    );
    assert!(
        db.fixture_load_package_family_data(&owner, source)
            .expect("still absent")
            .is_none()
    );
    family.head_flags = Some(1);
    assert!(
        db.fixture_commit_package_family_data(&anchor, &family, time(14), owner.clone(), &cancel)
            .is_err(),
        "actual protected head refused"
    );
    family.head_flags = Some(0);
    categories[0].outcome = PackageDataCategoryOutcome::Unavailable;
    categories[1].outcome = PackageDataCategoryOutcome::Unsafe;
    family.categories = Some(categories);
    assert!(
        db.fixture_commit_package_family_data(&anchor, &family, time(14), owner.clone(), &cancel)
            .is_err(),
        "all unavailable never accepted"
    );
    categories[0].outcome = PackageDataCategoryOutcome::Sampled(sample);
    categories[1].outcome = PackageDataCategoryOutcome::Absent;
    family.categories = Some(categories);
    let report = db
        .fixture_commit_package_family_data(&anchor, &family, time(14), owner.clone(), &cancel)
        .expect("actual synthetic family metadata sample");
    assert_eq!(report.revision, 1);
    assert_eq!(report.source, source);
    assert!(
        db.fixture_load_package_family_data(&owner, viewer)
            .expect("same family historical source")
            .as_ref()
            == Some(&report)
    );
    assert!(db.fixture_load_package_family_data(&other, viewer).is_err());
    assert!(
        db.fixture_commit_package_family_data(&anchor, &family, time(14), owner.clone(), &cancel)
            .is_err(),
        "family report CAS"
    );
    drop(db);
    let mut db = store(&dir).expect("reopen exact family aggregate");
    assert!(
        db.fixture_load_package_family_data(&owner, viewer)
            .expect("actual persisted family aggregate")
            .as_ref()
            == Some(&report)
    );
    let new_scope = PackageDataScope {
        temp_state: true,
        ..Default::default()
    };
    let second = db
        .fixture_prepare_package_family_data(owner.clone(), viewer, new_scope, time(14))
        .expect("same family different exact origin");
    assert_eq!(second.expected_revision(), Some(1));
    let zero = PortableCoverage {
        entries_seen: 0,
        files: 0,
        unique_files: 0,
        logical_bytes: 0,
        allocated_bytes: 0,
        ..sample
    };
    family.scope = new_scope;
    family.head = Some(second.identity().clone());
    family.categories =
        Some(
            PackageDataCategory::ALL.map(|category| PackageDataCategoryObservation {
                category,
                outcome: if new_scope.requested(category) {
                    PackageDataCategoryOutcome::Sampled(zero)
                } else {
                    PackageDataCategoryOutcome::NotRequested
                },
            }),
        );
    assert!(
        db.fixture_commit_package_family_data(
            &second,
            &family,
            time(14),
            owner.clone(),
            &AtomicBool::new(true)
        )
        .is_err()
    );
    let renewed = db
        .fixture_commit_package_family_data(&second, &family, time(14), owner.clone(), &cancel)
        .expect("complete observed empty direct category");
    assert_eq!(renewed.source, viewer);
    assert_eq!(renewed.revision, 2);
    assert_eq!(
        renewed.categories[0].outcome,
        PackageDataCategoryOutcome::NotRequested
    );
    assert!(
        db.fixture_load_package_family_data(&owner, source)
            .expect("same family single latest revision")
            .as_ref()
            == Some(&renewed)
    );
    let count: u32 = db
        .connection
        .query_row(
            "SELECT COUNT(*) FROM package_family_data_reports",
            [],
            |row| row.get(0),
        )
        .expect("one family not one version");
    assert_eq!(count, 1);

    let partial = scan(
        owner.clone(),
        vec![observation("fixture.app", 1, false)],
        PackageScanStatus::Partial,
        13,
        14,
        1,
        1,
    );
    assert!(
        db.fixture_commit_package_scan(
            owner.clone(),
            &partial,
            None,
            time(15),
            owner.clone(),
            &cancel
        )
        .is_err(),
        "base CAS"
    );
    assert!(
        db.fixture_commit_package_scan(
            owner.clone(),
            &partial,
            Some(1),
            time(15),
            other.clone(),
            &cancel
        )
        .is_err(),
        "final owner changed rolls back"
    );
    assert!(
        db.fixture_load_package_catalogue(&owner)
            .expect("original saved")
            .as_ref()
            == Some(&snapshot)
    );
    assert!(
        db.fixture_commit_package_scan(
            owner.clone(),
            &partial,
            Some(1),
            time(15),
            owner.clone(),
            &AtomicBool::new(true)
        )
        .is_err()
    );
    let next = db
        .fixture_commit_package_scan(
            owner.clone(),
            &partial,
            Some(1),
            time(15),
            owner.clone(),
            &cancel,
        )
        .expect("actual partial replaces latest only");
    // The dependency report is scoped to the replaced catalogue, not a
    // stable dependency fact for a package ID that survived that refresh.
    assert!(
        db.fixture_load_package_dependencies(&owner, target)
            .is_err()
    );
    assert!(
        db.fixture_commit_package_dependencies(&retry, &graph, time(15), owner.clone(), &cancel)
            .is_err()
    );
    let remaining: u32 = db
        .connection
        .query_row(
            "SELECT COUNT(*) FROM package_dependency_reports",
            [],
            |row| row.get(0),
        )
        .expect("atomic old report removal");
    assert_eq!(remaining, 0);
    assert!(db.fixture_load_package_family_data(&owner, source).is_err());
    let family_count: u32 = db
        .connection
        .query_row(
            "SELECT COUNT(*) FROM package_family_data_reports",
            [],
            |row| row.get(0),
        )
        .expect("atomic old family report removal");
    assert_eq!(family_count, 0);

    assert_eq!(next.revision, 2);
    assert_eq!(next.rows.len(), 1);
    assert_eq!(next.rows[0].id, first_id);
    assert_eq!(next.summary.status, PackageScanStatus::Partial);
    let reappeared = scan(
        owner.clone(),
        vec![observation("Fixture.App", 2, true)],
        PackageScanStatus::Complete,
        16,
        17,
        0,
        0,
    );
    assert!(
        db.fixture_commit_package_scan(
            owner.clone(),
            &first,
            Some(2),
            time(18),
            owner.clone(),
            &cancel
        )
        .is_err(),
        "older historical sample cannot overwrite newer"
    );
    let saved = db
        .fixture_commit_package_scan(
            owner.clone(),
            &reappeared,
            Some(2),
            time(18),
            owner.clone(),
            &cancel,
        )
        .expect("same exact instance reappears");
    assert_eq!(saved.rows[0].id, second_id);
    assert!(
        db.fixture_commit_package_scan(
            other.clone(),
            &reappeared,
            Some(3),
            time(19),
            other.clone(),
            &cancel
        )
        .is_err(),
        "wrong owner cannot adopt"
    );
    drop(db);
    let db = store(&dir).expect("reopen actual persisted scope");
    assert!(
        db.fixture_load_package_catalogue(&owner)
            .expect("actual saved snapshot")
            .as_ref()
            == Some(&saved)
    );
    let installed_count: u32 = db
        .connection
        .query_row("SELECT COUNT(*) FROM applications", [], |r| r.get(0))
        .expect("installed table");
    assert_eq!(installed_count, 1, "not an installed-inventory mutation");
    assert!(
        db.history_page_after(None, 50)
            .expect("history unchanged")
            .rows
            .is_empty()
    );
}

#[test]
fn standard_provider_intents_are_single_attempt_durable_and_uncertain_after_launch() {
    // All input is synthetic metadata in this disposable local SQLite
    // fixture. No Windows registration/image is opened or process launched.
    use crate::{
        DryRunRequest, EvidencePrepareRequest, InventoryCoverage, InventoryCoverageStatus,
        InventoryObservationToken, InventorySource, PlanVersion, UninstallProviderRequest,
        UninstallProviderRequestScope, codec::encode,
    };
    use rusqlite::params;
    use rustyclear_domain::{
        Candidate, CandidateId, Confidence, DataCategory, EvidenceCoverage, EvidenceCoverageStatus,
        EvidenceFactReason, EvidenceFileOrigin, EvidenceFileOriginCoverage, EvidenceFileScope,
        EvidenceGraphRow, EvidenceMsiRegistryScope, EvidenceMsiScope, EvidenceMsiServiceScope,
        EvidenceObjectKind, EvidenceOrigin, EvidenceOriginCoverage, EvidenceOriginReason,
        EvidenceOwnerEdge, EvidenceRelationship, EvidenceScanMode, EvidenceScanResult,
        EvidenceSourceKind, FileIdentity, ObjectId, ObjectLocation, ObjectRef, ObjectSnapshot,
        Ownership, RestoreCapability, StandardExecutionObservation, StandardImageObservation,
        StandardProcessOutcome, StandardRegistrationState, UserSid,
    };
    use std::sync::atomic::AtomicBool;

    let dir = fixture();
    let mut db = store(&dir).expect("fixture");
    let owner = UserSid::new("S-1-5-21-99".into()).expect("synthetic user");
    let wide =
        |text: &str| WindowsText::new(text.encode_utf16().collect()).expect("synthetic text");
    let root = wide(r"C:\Users\Fixture\AppData\Local\FixtureApp");
    let endpoint = r"C:\Users\Fixture\AppData\Local\FixtureApp\Uninstall.exe";
    let mut app = application();
    app.scope = ApplicationScope::User(owner.clone());
    app.identity = IdentityKey::Arp {
        hive: RegistryHive::User(owner.clone()),
        view: RegistryView::Shared,
        key: wide(r"Software\Microsoft\Windows\CurrentVersion\Uninstall\StandardFixture"),
    };
    app.observed_at = time(100);
    db.put_application(&app)
        .expect("actual isolated stored app");
    let scan = uuid::Uuid::new_v4();
    let coverage = vec![InventoryCoverage {
        source: InventorySource::ArpCurrentUser,
        status: InventoryCoverageStatus::Complete,
        observed: 1,
        emitted: 1,
        skipped: 0,
        issue_count: 0,
    }];
    db.connection
        .execute(
            "INSERT INTO scans(id,observed_at,coverage,conflicts) VALUES(?1,101,?2,0)",
            params![scan.to_string(), encode(&coverage).expect("coverage")],
        )
        .expect("synthetic source");
    db.connection.execute("INSERT INTO sources(identity,source,application_id,last_scan,observed_at,msi_registration) VALUES(?1,?2,?3,?4,100,0)",params![encode(&app.identity).expect("identity"),InventorySource::ArpCurrentUser as u8,app.id.to_string(),scan.to_string()]).expect("actual binding");
    let mut request = DryRunRequest {
        observation: InventoryObservationToken(scan),
        application_id: app.id,
        expected_identity: app.identity.clone(),
        expected_scope: app.scope.clone(),
        expected_observed_at: app.observed_at,
        previous: None,
    };
    let cancel = AtomicBool::new(false);
    let mut create_graph = |db: &mut Store, at: i64| {
        let review = db
            .create_dry_run_plan_at(&request, time(at))
            .expect("sealed review");
        let version = PlanVersion {
            id: review.plan.id(),
            revision: review.plan.revision(),
        };
        request.previous = Some(version);
        let prepare = EvidencePrepareRequest {
            msi_service_scope: EvidenceMsiServiceScope::NotRequested,
            msi_registry_scope: EvidenceMsiRegistryScope::NotRequested,
            msi_scope: EvidenceMsiScope::NotRequested,
            msi_selected: None,
            review: request.clone(),
            version,
            mode: EvidenceScanMode::Quick,
            file_scope: EvidenceFileScope::InstallTreeOnly,
            executable_hint: None,
            shortcut_hints: vec![],
            shortcut_hints_limited: false,
            declared_install_location: Some(root.clone()),
            competing_roots: vec![],
        };
        let anchor = db
            .prepare_evidence_scan_at(&prepare, time(at + 1))
            .expect("exact saved scope");
        let row = |directory: bool, path: WindowsText, file_id: u8| {
            let observed = time(at + 2);
            let mut evidence = vec![
                EvidenceFactReason::DeclaredInstallRoot.fact(observed),
                EvidenceFactReason::PhysicalFileId.fact(observed),
                EvidenceFactReason::UnverifiedProtection.fact(observed),
                EvidenceFactReason::UnverifiedOwnership.fact(observed),
            ];
            if directory {
                evidence.push(EvidenceFactReason::DirectoryContext.fact(observed));
            }
            EvidenceGraphRow {
                candidate: Candidate {
                    id: CandidateId::new(),
                    object: ObjectRef {
                        id: ObjectId::new(),
                        location: ObjectLocation::File {
                            path,
                            identity: Some(FileIdentity {
                                volume_serial: 1,
                                file_id: [file_id; 16],
                            }),
                            owner_sid: Some(owner.clone()),
                        },
                        snapshot: ObjectSnapshot {
                            observed_at: observed,
                            logical_bytes: (!directory).then_some(64),
                            allocated_bytes: (!directory).then_some(4096),
                            content_sha256: None,
                        },
                    },
                    evidence,
                    confidence: Confidence::new(if directory { 59 } else { 72 }).expect("score"),
                    ownership: Ownership::Unknown,
                    protection: Protection::Unknown,
                    category: DataCategory::Unknown,
                    size_bytes: (!directory).then_some(64),
                    restore: RestoreCapability::Unknown,
                },
                kind: if directory {
                    EvidenceObjectKind::Directory
                } else {
                    EvidenceObjectKind::File
                },
                source: EvidenceSourceKind::InstallTree,
                link_count: Some(1),
                owners: vec![EvidenceOwnerEdge {
                    application_id: app.id,
                    relationship: EvidenceRelationship::Inferred,
                }],
                origins: vec![EvidenceOrigin::InstallTree],
                registry_proof: None,
                value_read: None,
                file_origin: Some(EvidenceFileOrigin::StandardInstallRoot),
                shortcut_proof: None,
            }
        };
        let rows = vec![row(true, root.clone(), 1), row(false, wide(endpoint), 2)];
        let matched = rows[1].candidate.object.id;
        let result = EvidenceScanResult {
            msi_service_scope: EvidenceMsiServiceScope::NotRequested,
            msi_services: None,
            msi_registry_scope: EvidenceMsiRegistryScope::NotRequested,
            msi_registry: None,
            msi_scope: EvidenceMsiScope::NotRequested,
            msi: None,
            id: anchor.id(),
            application_id: app.id,
            mode: EvidenceScanMode::Quick,
            file_scope: EvidenceFileScope::InstallTreeOnly,
            started_at: time(at + 1),
            finished_at: time(at + 3),
            coverage: vec![
                EvidenceCoverage {
                    source: EvidenceSourceKind::InstallTree,
                    status: EvidenceCoverageStatus::Complete,
                    observed: 2,
                    emitted: 2,
                    skipped: 0,
                    issues: 0,
                },
                EvidenceCoverage {
                    source: EvidenceSourceKind::Registration,
                    status: EvidenceCoverageStatus::NotRun,
                    observed: 0,
                    emitted: 0,
                    skipped: 0,
                    issues: 0,
                },
            ],
            origin_coverage: vec![
                EvidenceOriginCoverage {
                    origin: EvidenceOrigin::InstallTree,
                    status: EvidenceCoverageStatus::Complete,
                    reason: EvidenceOriginReason::Completed,
                    observed: 2,
                    emitted: 2,
                    skipped: 0,
                    issues: 0,
                    raw_value_reads: 0,
                    raw_bytes_read: 0,
                },
                EvidenceOriginCoverage {
                    origin: EvidenceOrigin::ExactRegistration,
                    status: EvidenceCoverageStatus::NotRun,
                    reason: EvidenceOriginReason::ScopeUnavailable,
                    observed: 0,
                    emitted: 0,
                    skipped: 0,
                    issues: 0,
                    raw_value_reads: 0,
                    raw_bytes_read: 0,
                },
            ],
            file_origin_coverage: vec![EvidenceFileOriginCoverage {
                origin: EvidenceFileOrigin::StandardInstallRoot,
                status: EvidenceCoverageStatus::Complete,
                reason: EvidenceOriginReason::Completed,
                observed: 2,
                emitted: 2,
                skipped: 0,
                issues: 0,
                link_reads: 0,
                link_bytes_read: 0,
            }],
            rows,
        };
        let graph = db
            .commit_evidence_scan_at(&anchor, &result, time(at + 4))
            .expect("actual synthetic graph");
        (
            UninstallProviderRequest {
                review: request.clone(),
                version,
                scope: UninstallProviderRequestScope::ArpStandard {
                    graph_id: graph,
                    competing_roots: vec![],
                },
            },
            StandardImageObservation {
                matched_object: matched,
                endpoint: endpoint.into(),
                signer: "Synthetic fixture marker (not a native signer)".into(),
                started_at: time(at + 6),
                finished_at: time(at + 7),
            },
        )
    };

    let (first, image) = create_graph(&mut db, 110);
    // Exact nonempty v21 migration with existing sealed graph; no synthesized
    // attempts or historical authority from earlier operations.
    drop(db);
    {
        let connection =
            rusqlite::Connection::open(dir.path().join("state.sqlite3")).expect("fixture DB");
        schema::configure(&connection).expect("fixture config");
        connection
            .execute_batch("DROP TABLE manual_snapshot_sessions; DROP TABLE quarantine_copy_attempts; DROP TABLE package_removal_attempts; DROP TABLE package_operation_applications; DROP TABLE standard_uninstall_attempts; PRAGMA user_version=21;")
            .expect("actual v21");
    }
    let mut db = store(&dir).expect("v21 to v22");
    let anchor = |db: &Store, provider: &UninstallProviderRequest, at| {
        db.prepare_uninstall_preflight_at(provider, &owner, time(at), &cancel)
            .expect("current exact own anchor")
    };
    let mut mismatched = image.clone();
    mismatched.matched_object = ObjectId::new();
    assert!(
        db.fixture_standard_begin(
            anchor(&db, &first, 115),
            mismatched,
            &owner,
            time(118),
            &cancel
        )
        .is_err()
    );
    let mut changed_endpoint = image.clone();
    changed_endpoint.endpoint.push_str(".different");
    assert!(
        db.fixture_standard_begin(
            anchor(&db, &first, 115),
            changed_endpoint,
            &owner,
            time(118),
            &cancel
        )
        .is_err(),
        "same object cannot authorize a different displayed endpoint"
    );
    assert!(
        db.fixture_standard_begin(
            anchor(&db, &first, 115),
            image.clone(),
            &owner,
            time(118),
            &AtomicBool::new(true)
        )
        .is_err()
    );
    assert!(
        db.snapshot()
            .expect("no preview mutation")
            .history
            .is_empty()
    );
    let permit = db
        .fixture_standard_begin(
            anchor(&db, &first, 115),
            image.clone(),
            &owner,
            time(118),
            &cancel,
        )
        .expect("durable first intent");
    let id = permit.operation_id();
    let before = db
        .history_detail(id)
        .expect("actual history")
        .expect("operation");
    let stored = before.standard_attempt.expect("actual sidecar");
    assert!(stored.observation.is_none() && stored.reconciliation_required);
    assert_eq!(before.entry.status, OperationStatus::Uninstalling);
    assert_eq!(before.recorded_steps, 1);
    assert_eq!(before.audit_events, 5);
    assert!(
        db.record_intent(&StepIntent {
            key: stored.origin.key,
            recorded_at: time(119)
        })
        .is_err()
    );
    assert!(
        db.transition_operation(id, OperationStatus::Failed, time(119))
            .is_err()
    );
    assert!(
        db.record_outcome(&StepOutcome {
            key: stored.origin.key,
            recorded_at: time(119),
            disposition: StepDisposition::Completed {
                change: KnownChange::Changed
            }
        })
        .is_err()
    );
    let standard = db
        .load_plan(before.entry.plan_id, before.entry.revision)
        .expect("actual plan")
        .expect("present");
    assert!(
        db.insert_plan(
            &Plan::new(
                standard.id(),
                PlanRevision::new(2).expect("revision"),
                standard.application_id(),
                standard.scope().clone(),
                standard.mode(),
                time(119),
                standard.expires_at(),
                standard.steps().to_vec()
            )
            .expect("shape")
        )
        .is_err()
    );
    let success = StandardExecutionObservation {
        process: StandardProcessOutcome::Exited { code: 0 },
        registration: StandardRegistrationState::Absent,
        started_at: Some(time(119)),
        finished_at: Some(time(120)),
    };
    let result = db
        .fixture_standard_finish(permit, success, time(121))
        .expect("synthetic actual durable observation");
    assert_eq!(result.observation, Some(success));
    assert!(!result.reconciliation_required);
    let after = db.history_detail(id).expect("history").expect("operation");
    assert_eq!(
        after.entry.status,
        OperationStatus::PartiallyCompleted,
        "not whole-app removal"
    );
    assert_eq!(after.standard_attempt, Some(result));
    assert!(
        db.fixture_standard_begin(
            anchor(&db, &first, 122),
            StandardImageObservation {
                started_at: time(123),
                finished_at: time(124),
                ..image
            },
            &owner,
            time(125),
            &cancel
        )
        .is_err(),
        "same exact prior review cannot replay"
    );

    // Nonempty v23→24 migration preserves the actual earlier Standard journal
    // and both existing v23 package tables.
    drop(db);
    {
        let connection =
            rusqlite::Connection::open(dir.path().join("state.sqlite3")).expect("fixture DB");
        schema::configure(&connection).expect("fixture config");
        connection
            .execute_batch("DROP TABLE manual_snapshot_sessions; DROP TABLE quarantine_copy_attempts; PRAGMA user_version=23;")
            .expect("actual nonempty prior schema");
    }
    let mut db = store(&dir).expect("dedicated copy migration");
    assert_eq!(
        db.history_detail(id)
            .expect("history")
            .expect("prior standard")
            .standard_attempt
            .expect("actual preserved sidecar")
            .observation,
        Some(success)
    );
    let (next, image) = create_graph(&mut db, 130);
    // Real dedicated BackupOnly transaction on the same kind of fresh synthetic
    // selected graph. No native file/content handle is ever opened.
    use rustyclear_domain::{
        QuarantineCopyDisposition, QuarantineCopyIo, QuarantineCopyNative,
        QuarantineCopyObservation, QuarantineCopyPayloadEffect, QuarantineCopyReview,
        QuarantineCopyReviewStatus, QuarantineCopyVaultEffect, QuarantineCopyVaultStatus,
        QuarantineFileSourceSample, QuarantineMetadataStatus, QuarantinePayloadReceipt,
    };
    use sha2::{Digest, Sha256};
    let graph_id = match &next.scope {
        UninstallProviderRequestScope::ArpStandard { graph_id, .. } => *graph_id,
        _ => panic!("fixture current ARP graph"),
    };
    let backup = crate::QuarantineCopyRequest {
        review: next.review.clone(),
        version: next.version,
        graph_id,
        object_id: image.matched_object,
        expected_source: image.endpoint.clone(),
        expected_bytes: 64,
        competing_roots: vec![],
    };
    let copy_review = |start, finish| QuarantineCopyReview {
        status: QuarantineCopyReviewStatus::QualifiedMetadata,
        started_at: Some(time(start)),
        finished_at: Some(time(finish)),
        vault: Some(QuarantineCopyVaultStatus::Absent),
    };
    let mut different = backup.clone();
    different.expected_source.push_str(".different");
    assert!(
        db.fixture_backup_copy_begin(
            &different,
            &owner,
            copy_review(135, 136),
            time(137),
            &cancel
        )
        .is_err()
    );
    let copy = db
        .fixture_backup_copy_begin(&backup, &owner, copy_review(135, 136), time(137), &cancel)
        .expect("actual isolated copy intent and manifest");
    let copy_id = copy.operation_id();
    let manifest = copy.manifest().clone();
    let pending = db
        .history_detail(copy_id)
        .expect("history")
        .expect("copy op");
    assert_eq!(pending.entry.status, OperationStatus::BackingUp);
    assert_eq!(pending.audit_events, 5);
    assert!(
        pending
            .copy_attempt
            .as_ref()
            .is_some_and(|r| r.observation.is_none() && r.reconciliation_required)
    );
    let pending_manifest = db
        .quarantine_detail(manifest.id)
        .expect("actual pending manifest");
    assert!(
        pending_manifest.entry.record.receipt.is_none() && pending_manifest.copy_attempt.is_some()
    );
    let dedicated = db
        .load_plan(pending.entry.plan_id, pending.entry.revision)
        .expect("plan")
        .expect("present");
    assert_eq!(dedicated.mode(), PlanMode::BackupOnly);
    assert!(db.insert_plan(&dedicated).is_err());
    assert!(
        db.record_outcome(&StepOutcome {
            key: manifest.step,
            recorded_at: time(138),
            disposition: StepDisposition::Completed {
                change: KnownChange::Changed
            }
        })
        .is_err()
    );
    assert!(
        db.fixture_standard_begin(
            anchor(&db, &next, 135),
            image.clone(),
            &owner,
            time(138),
            &cancel
        )
        .is_err()
    );
    let hash: [u8; 32] = Sha256::digest([7u8; 64]).into();
    let verified = QuarantineCopyObservation {
        started_at: Some(time(138)),
        finished_at: Some(time(140)),
        vault_effect: QuarantineCopyVaultEffect::Created,
        payload_effect: QuarantineCopyPayloadEffect::Created,
        disposition: QuarantineCopyDisposition::Verified,
        reason: None,
        io: QuarantineCopyIo {
            source_requested: 130,
            source_read: 128,
            payload_write_requested: 64,
            payload_written: 64,
            payload_read_requested: 65,
            payload_read: 64,
        },
    };
    let receipt = QuarantinePayloadReceipt {
        backup_ref: manifest.backup_ref,
        vault_identity: FileIdentity {
            volume_serial: 1,
            file_id: [3; 16],
        },
        payload_identity: FileIdentity {
            volume_serial: 1,
            file_id: [4; 16],
        },
        bytes: 64,
        payload_last_write: 1,
        sha256: hash,
        verified_at: time(139),
        metadata: QuarantineMetadataStatus::Partial,
    };
    let source = QuarantineFileSourceSample {
        identity: FileIdentity {
            volume_serial: 1,
            file_id: [2; 16],
        },
        bytes: 64,
        last_write: 1,
        sha256: hash,
        observed_at: time(140),
    };
    let saved = db
        .fixture_backup_copy_finish(
            copy,
            QuarantineCopyNative {
                observation: verified,
                receipt: Some(receipt),
                source: Some(source),
            },
            time(141),
        )
        .expect("same transaction receipt+actual outcome+source sample");
    assert_eq!(saved.observation, Some(verified));
    assert!(!saved.reconciliation_required);
    let detail = db
        .quarantine_detail(manifest.id)
        .expect("actual verified manifest");
    assert_eq!(
        detail.entry.copy_disposition,
        Some(QuarantineCopyDisposition::Verified)
    );
    assert!(detail.file_lifecycle.is_some() && detail.entry.record.receipt.is_some());
    assert_eq!(detail.copy_attempt, Some(saved));
    assert!(
        db.fixture_backup_copy_begin(&backup, &owner, copy_review(142, 143), time(144), &cancel)
            .is_err()
    );
    let image = StandardImageObservation {
        started_at: time(146),
        finished_at: time(147),
        ..image
    };
    let permit = db
        .fixture_standard_begin(anchor(&db, &next, 145), image, &owner, time(148), &cancel)
        .expect("new exact reviewed attempt after completed copy");
    let uncertain_id = permit.operation_id();
    let uncertain = StandardExecutionObservation {
        process: StandardProcessOutcome::Exited { code: 3010 },
        registration: StandardRegistrationState::Present,
        started_at: Some(time(149)),
        finished_at: Some(time(150)),
    };
    let actual = db
        .fixture_standard_finish(permit, uncertain, time(151))
        .expect("typed unresolved ARP result");
    assert!(actual.reconciliation_required);
    assert_eq!(
        actual.observation,
        Some(uncertain),
        "raw exit code is not an MSI reboot claim"
    );
    let prior_receipt = detail.entry.record.receipt.clone();
    drop(db);
    {
        let connection = rusqlite::Connection::open(dir.path().join("state.sqlite3"))
            .expect("nonempty v24 fixture");
        schema::configure(&connection).expect("fixture config");
        connection
            .execute_batch("DROP TABLE manual_snapshot_sessions; PRAGMA user_version=24;")
            .expect("actual nonempty v24 with verified copy and unresolved Standard");
    }
    let mut db = store(&dir).expect("v24 to v25 reopen unresolved attempt");
    let reopened = db
        .history_detail(uncertain_id)
        .expect("history")
        .expect("unresolved operation");
    assert_eq!(reopened.entry.status, OperationStatus::Uninstalling);
    assert_eq!(reopened.standard_attempt, Some(actual));
    assert_eq!(db.unresolved_steps(10).expect("unresolved").len(), 1);
    let reopened_copy = db.history_detail(copy_id).expect("history").expect("copy");
    assert_eq!(
        reopened_copy
            .copy_attempt
            .expect("actual copy sidecar")
            .observation,
        Some(verified)
    );
    let reopened_manifest = db
        .quarantine_detail(manifest.id)
        .expect("preserved copy manifest");
    assert!(
        reopened_manifest.entry.record.receipt == prior_receipt,
        "previous verified receipt remains exactly equal after migration"
    );
    assert_eq!(
        reopened_manifest.entry.copy_disposition,
        Some(QuarantineCopyDisposition::Verified)
    );
    assert!(reopened_manifest.file_lifecycle.is_some());
    let (next, image) = create_graph(&mut db, 170);
    let blocked = crate::QuarantineCopyRequest {
        review: next.review.clone(),
        version: next.version,
        graph_id: match &next.scope {
            UninstallProviderRequestScope::ArpStandard { graph_id, .. } => *graph_id,
            _ => panic!("fixture ARP"),
        },
        object_id: image.matched_object,
        expected_source: image.endpoint.clone(),
        expected_bytes: 64,
        competing_roots: vec![],
    };
    assert!(
        db.fixture_backup_copy_begin(&blocked, &owner, copy_review(175, 176), time(177), &cancel)
            .is_err()
    );
    assert!(
        db.fixture_standard_begin(anchor(&db, &next, 175), image, &owner, time(178), &cancel)
            .is_err(),
        "global unresolved standard blocks a new attempt"
    );
    // An unrelated read-only legacy journal operation need not be blocked by
    // the unresolved mutating provider attempt. No system source is touched.
    let readonly = Plan::new(
        PlanId::new(),
        PlanRevision::new(1).expect("revision"),
        app.id,
        app.scope.clone(),
        PlanMode::DryRun,
        time(180),
        time(190),
        vec![PlanStep {
            index: 0,
            action: PlanAction::Review,
            target: PlanTarget::Application(app.id),
            preconditions: vec![],
        }],
    )
    .expect("read-only plan");
    db.insert_plan(&readonly)
        .expect("read-only plan unaffected");
    let header = OperationHeader::new(OperationId::new(), &readonly, time(181))
        .expect("read-only operation");
    db.begin_operation(&header)
        .expect("read-only journal unaffected");
}

#[test]
fn historical_own_snapshots_compare_actual_recorded_rows_and_keyset() {
    use crate::{
        DiskAnalysisRequest, DryRunRequest, EvidencePrepareRequest, InventoryCoverage,
        InventoryCoverageStatus, InventoryObservationToken, InventorySource, ManualSnapshotPurpose,
        ManualSnapshotState, PlanVersion, SnapshotChoice, SnapshotCompareRequest,
        SnapshotExportRequest, SnapshotHistoryRequest, codec::encode, project_snapshot_export,
    };
    use rusqlite::params;
    use rustyclear_domain::*;
    use std::sync::atomic::AtomicBool;

    let dir = fixture();
    let mut db = store(&dir).expect("isolated own snapshot fixture");
    let owner = UserSid::new("S-1-5-21-99".into()).expect("synthetic owner");
    let wide = |text: &str| WindowsText::new(text.encode_utf16().collect()).expect("fixture text");
    let mut app = application();
    let key = wide(r"Software\Microsoft\Windows\CurrentVersion\Uninstall\SnapshotFixture");
    app.scope = ApplicationScope::User(owner.clone());
    app.identity = IdentityKey::Arp {
        hive: RegistryHive::User(owner.clone()),
        view: RegistryView::Shared,
        key: key.clone(),
    };
    app.observed_at = time(1000);
    let scan = uuid::Uuid::new_v4();
    let coverage = vec![InventoryCoverage {
        source: InventorySource::ArpCurrentUser,
        status: InventoryCoverageStatus::Complete,
        observed: 1,
        emitted: 1,
        skipped: 0,
        issue_count: 0,
    }];
    let raw = encode(&app.identity).expect("exact fixture identity");
    db.connection
        .execute(
            "INSERT INTO scans(id,observed_at,coverage,conflicts) VALUES(?1,1005,?2,0)",
            params![scan.to_string(), encode(&coverage).expect("coverage")],
        )
        .expect("fixture inventory");
    db.connection
        .execute(
            "INSERT INTO applications(id,record) VALUES(?1,?2)",
            params![app.id.to_string(), encode(&app).expect("app")],
        )
        .expect("fixture app");
    db.connection
        .execute(
            "INSERT INTO identities(identity,application_id) VALUES(?1,?2)",
            params![&raw, app.id.to_string()],
        )
        .expect("fixture identity");
    db.connection.execute("INSERT INTO sources(identity,source,application_id,last_scan,observed_at,msi_registration) VALUES(?1,3,?2,?3,1000,0)",params![&raw,app.id.to_string(),scan.to_string()]).expect("actual typed fixture source");
    let mut review = DryRunRequest {
        observation: InventoryObservationToken(scan),
        application_id: app.id,
        expected_identity: app.identity.clone(),
        expected_scope: app.scope.clone(),
        expected_observed_at: app.observed_at,
        previous: None,
    };
    let sealed = db
        .create_dry_run_plan_at(&review, time(1100))
        .expect("sealed fixture review");
    let version = PlanVersion {
        id: sealed.plan.id(),
        revision: sealed.plan.revision(),
    };
    review.previous = Some(version);
    let root = wide(r"C:\Users\Fixture\AppData\Local\SnapshotFixture");
    let prepare = EvidencePrepareRequest {
        review,
        version,
        mode: EvidenceScanMode::Quick,
        file_scope: EvidenceFileScope::InstallTreeOnly,
        msi_scope: EvidenceMsiScope::NotRequested,
        msi_selected: None,
        msi_registry_scope: EvidenceMsiRegistryScope::NotRequested,
        msi_service_scope: EvidenceMsiServiceScope::NotRequested,
        executable_hint: None,
        shortcut_hints: vec![],
        shortcut_hints_limited: false,
        declared_install_location: Some(root.clone()),
        competing_roots: vec![],
    };
    // Actual nonempty prior v24 schema, preserving earlier inventory/seal
    // and the existing v24 copy and v23 package/Standard tables.
    drop(db);
    {
        let connection =
            rusqlite::Connection::open(dir.path().join("state.sqlite3")).expect("fixture DB");
        schema::configure(&connection).expect("fixture config");
        connection
            .execute_batch("DROP TABLE manual_snapshot_sessions; PRAGMA user_version=24;")
            .expect("actual nonempty prior schema");
    }
    let mut db = store(&dir).expect("manual session migration");
    let cancel = AtomicBool::new(false);
    // Actual metadata commits; no real user path or registry is queried. The
    // marker timestamps and sizes are synthetic, not a file-change assertion.
    let commit = |db: &mut Store, index: u32, purpose: Option<ManualSnapshotPurpose>| {
        let at = time(1101 + i64::from(index) * 3);
        let anchor = match purpose {
            Some(purpose) => {
                db.prepare_manual_snapshot_capture_at(&prepare, purpose, &owner, at, &cancel)
            }
            None => db.prepare_evidence_scan_at(&prepare, at),
        }
        .expect("fixture graph anchor");
        assert_eq!(anchor.manual_snapshot_purpose(), purpose);
        let bytes = if index == 0 { 10 } else { 20 };
        let file = |path: WindowsText, file_id: u8, directory: bool| {
            let mut facts = vec![
                EvidenceFactReason::DeclaredInstallRoot.fact(at),
                EvidenceFactReason::PhysicalFileId.fact(at),
                EvidenceFactReason::UnverifiedProtection.fact(at),
                EvidenceFactReason::UnverifiedOwnership.fact(at),
            ];
            if directory {
                facts.push(EvidenceFactReason::DirectoryContext.fact(at));
            }
            let logical = (!directory).then_some(bytes);
            EvidenceGraphRow {
                candidate: Candidate {
                    id: CandidateId::new(),
                    object: ObjectRef {
                        id: ObjectId::new(),
                        location: ObjectLocation::File {
                            path,
                            identity: Some(FileIdentity {
                                volume_serial: 1,
                                file_id: [file_id; 16],
                            }),
                            owner_sid: Some(owner.clone()),
                        },
                        snapshot: ObjectSnapshot {
                            observed_at: at,
                            logical_bytes: logical,
                            allocated_bytes: (!directory).then_some(4096),
                            content_sha256: None,
                        },
                    },
                    evidence: facts,
                    confidence: Confidence::new(if directory { 59 } else { 72 }).expect("score"),
                    ownership: Ownership::Unknown,
                    protection: Protection::Unknown,
                    category: DataCategory::Unknown,
                    size_bytes: logical,
                    restore: RestoreCapability::Unknown,
                },
                kind: if directory {
                    EvidenceObjectKind::Directory
                } else {
                    EvidenceObjectKind::File
                },
                source: EvidenceSourceKind::InstallTree,
                link_count: Some(1),
                owners: vec![EvidenceOwnerEdge {
                    application_id: app.id,
                    relationship: EvidenceRelationship::Inferred,
                }],
                origins: vec![EvidenceOrigin::InstallTree],
                registry_proof: None,
                value_read: None,
                file_origin: Some(EvidenceFileOrigin::StandardInstallRoot),
                shortcut_proof: None,
            }
        };
        let registry = |location: ObjectLocation, kind: EvidenceObjectKind, size: Option<u64>| {
            EvidenceGraphRow {
                candidate: Candidate {
                    id: CandidateId::new(),
                    object: ObjectRef {
                        id: ObjectId::new(),
                        location,
                        snapshot: ObjectSnapshot {
                            observed_at: at,
                            logical_bytes: size,
                            allocated_bytes: None,
                            content_sha256: None,
                        },
                    },
                    evidence: vec![
                        EvidenceFactReason::ExactRegistration.fact(at),
                        EvidenceFactReason::UnverifiedProtection.fact(at),
                        EvidenceFactReason::UnverifiedOwnership.fact(at),
                    ],
                    confidence: Confidence::new(82).expect("score"),
                    ownership: Ownership::Unknown,
                    protection: Protection::Unknown,
                    category: DataCategory::Unknown,
                    size_bytes: size,
                    restore: RestoreCapability::Unknown,
                },
                kind,
                source: EvidenceSourceKind::Registration,
                link_count: None,
                owners: vec![EvidenceOwnerEdge {
                    application_id: app.id,
                    relationship: EvidenceRelationship::Declared,
                }],
                origins: vec![EvidenceOrigin::ExactRegistration],
                registry_proof: Some(RegistryLinkProof::SelectedRegistration),
                value_read: (kind == EvidenceObjectKind::RegistryValue)
                    .then_some(EvidenceValueRead::MetadataOnly),
                file_origin: None,
                shortcut_proof: None,
            }
        };
        let root_row = file(root.clone(), 1, true);
        let object = file(
            wide(r"C:\Users\Fixture\AppData\Local\SnapshotFixture\fixture.bin"),
            2,
            false,
        );
        let registry_key = registry(
            ObjectLocation::RegistryKey {
                hive: RegistryHive::User(owner.clone()),
                view: RegistryView::Shared,
                key: key.clone(),
            },
            EvidenceObjectKind::RegistryKey,
            None,
        );
        let registry_value = registry(
            ObjectLocation::RegistryValue {
                hive: RegistryHive::User(owner.clone()),
                view: RegistryView::Shared,
                key: key.clone(),
                value: RegistryValueName::Named(wide("SnapshotValue")),
                value_type: if index == 0 { 3 } else { 4 },
            },
            EvidenceObjectKind::RegistryValue,
            Some(bytes),
        );
        let result = EvidenceScanResult {
            msi_service_scope: EvidenceMsiServiceScope::NotRequested,
            msi_services: None,
            msi_registry_scope: EvidenceMsiRegistryScope::NotRequested,
            msi_registry: None,
            msi_scope: EvidenceMsiScope::NotRequested,
            msi: None,
            id: anchor.id(),
            application_id: app.id,
            mode: EvidenceScanMode::Quick,
            file_scope: EvidenceFileScope::InstallTreeOnly,
            started_at: at,
            finished_at: time(at.get() + 1),
            coverage: [
                EvidenceSourceKind::InstallTree,
                EvidenceSourceKind::Registration,
            ]
            .into_iter()
            .map(|source| EvidenceCoverage {
                source,
                status: EvidenceCoverageStatus::Complete,
                observed: 2,
                emitted: 2,
                skipped: 0,
                issues: 0,
            })
            .collect(),
            origin_coverage: [
                EvidenceOrigin::InstallTree,
                EvidenceOrigin::ExactRegistration,
            ]
            .into_iter()
            .map(|origin| EvidenceOriginCoverage {
                origin,
                status: EvidenceCoverageStatus::Complete,
                reason: EvidenceOriginReason::Completed,
                observed: 2,
                emitted: 2,
                skipped: 0,
                issues: 0,
                raw_value_reads: 0,
                raw_bytes_read: 0,
            })
            .collect(),
            file_origin_coverage: vec![EvidenceFileOriginCoverage {
                origin: EvidenceFileOrigin::StandardInstallRoot,
                status: EvidenceCoverageStatus::Complete,
                reason: EvidenceOriginReason::Completed,
                observed: 2,
                emitted: 2,
                skipped: 0,
                issues: 0,
                link_reads: 0,
                link_bytes_read: 0,
            }],
            rows: vec![root_row, object, registry_key, registry_value],
        };
        if purpose == Some(ManualSnapshotPurpose::Begin) {
            assert!(
                db.commit_evidence_scan_cancelled_at(&anchor, &result, time(at.get() + 2))
                    .is_err()
            );
            // Cancellation before commit creates neither side of the linkage.
            assert!(db.evidence_scan_page(anchor.id(), 0, 1).is_err());
            assert!(
                db.manual_snapshot_sessions_for_test(app.id, &owner, &cancel)
                    .expect("no session yet")
                    .entries
                    .iter()
                    .all(|session| session.state != ManualSnapshotState::Active)
            );
        }
        db.commit_evidence_scan_at(&anchor, &result, time(at.get() + 2))
            .expect("actual synthetic metadata graph")
    };
    let a_id = commit(&mut db, 0, Some(ManualSnapshotPurpose::Begin));
    let active = db
        .manual_snapshot_sessions_for_test(app.id, &owner, &cancel)
        .expect("actual atomic baseline")
        .entries[0];
    assert_eq!(active.before.id, a_id);
    assert_eq!(active.state, ManualSnapshotState::Active);
    assert_eq!(active.revision, 1);
    assert!(active.after.is_none());
    assert!(
        db.prepare_manual_snapshot_capture_at(
            &prepare,
            ManualSnapshotPurpose::Begin,
            &owner,
            time(1104),
            &cancel
        )
        .is_err()
    );
    let mut stale = active.target();
    stale.revision = 2;
    assert!(
        db.prepare_manual_snapshot_capture_at(
            &prepare,
            ManualSnapshotPurpose::Finish(stale),
            &owner,
            time(1104),
            &cancel
        )
        .is_err()
    );
    let b_id = commit(
        &mut db,
        1,
        Some(ManualSnapshotPurpose::Finish(active.target())),
    );
    let finished = db
        .manual_snapshot_sessions_for_test(app.id, &owner, &cancel)
        .expect("actual atomic finish")
        .entries[0];
    assert_eq!(finished.state, ManualSnapshotState::Finished);
    assert_eq!(finished.after.expect("actual after").id, b_id);
    assert_eq!(finished.before.id, a_id);
    assert_eq!(finished.revision, 2);
    assert!(
        db.abandon_manual_snapshot_session_for_test(
            app.id,
            active.target(),
            &owner,
            time(1107),
            &cancel
        )
        .is_err()
    );
    let abandoned_id = commit(&mut db, 2, Some(ManualSnapshotPurpose::Begin));
    let active = db
        .manual_snapshot_sessions_for_test(app.id, &owner, &cancel)
        .expect("second actual baseline")
        .entries[0];
    assert_eq!(active.before.id, abandoned_id);
    assert!(
        db.abandon_manual_snapshot_session_for_test(
            app.id,
            active.target(),
            &owner,
            time(1109),
            &AtomicBool::new(true)
        )
        .is_err()
    );
    let abandoned = db
        .abandon_manual_snapshot_session_for_test(
            app.id,
            active.target(),
            &owner,
            time(1109),
            &cancel,
        )
        .expect("actual local terminal CAS, no graph deletion");
    assert_eq!(abandoned.state, ManualSnapshotState::Abandoned);
    assert!(abandoned.after.is_none());
    assert_eq!(abandoned.before.id, abandoned_id);
    assert!(db.evidence_scan_page(abandoned_id, 0, 1).is_ok());
    commit(&mut db, 3, Some(ManualSnapshotPurpose::Standalone));
    assert_eq!(
        db.manual_snapshot_sessions_for_test(app.id, &owner, &cancel)
            .expect("standalone not a session")
            .entries
            .len(),
        2
    );
    for index in 4..101 {
        commit(&mut db, index, None);
    }
    let request = SnapshotHistoryRequest {
        application_id: app.id,
        cursor: None,
    };
    let first = db
        .snapshot_history_for_test(&request, &owner, &cancel)
        .expect("bounded first history page");
    assert_eq!(first.examined, 100);
    assert_eq!(first.entries.len(), 100);
    let b = *first
        .entries
        .iter()
        .find(|row| row.id == b_id)
        .expect("actual B choice");
    let next = SnapshotHistoryRequest {
        application_id: app.id,
        cursor: first.next,
    };
    let second = db
        .snapshot_history_for_test(&next, &owner, &cancel)
        .expect("actual examined keyset continuation");
    assert_eq!(second.examined, 1);
    assert!(second.next.is_none());
    assert_eq!(second.entries[0].id, a_id);
    let a = second.entries[0];
    commit(&mut db, 101, None);
    assert!(matches!(
        db.snapshot_history_for_test(&next, &owner, &cancel),
        Err(StorageError::SnapshotChanged)
    ));
    // An append changes the list stamp, not the two explicitly selected
    // immutable historical observations.
    let pair = SnapshotCompareRequest {
        application_id: app.id,
        a,
        b,
    };
    let report = db
        .compare_snapshots_for_test(&pair, &owner, &cancel)
        .expect("actual same-owner two-graph comparison");
    assert_eq!((report.a, report.b), (a, b));
    assert_eq!(
        report.file_comparability,
        SnapshotFileComparability::SameRecordedRoot
    );
    assert_eq!(report.counts.same_recorded_metadata, 2);
    assert_eq!(report.counts.different_recorded_metadata, 2);
    assert_eq!(report.entries.len(), 4);
    assert_eq!(report.counts.only_a + report.counts.only_b, 0);
    assert!(matches!(
        db.compare_snapshots_for_test(&SnapshotCompareRequest { b: a, ..pair }, &owner, &cancel),
        Err(StorageError::SnapshotIncompatible(
            SnapshotIncompatibility::SameSnapshot
        ))
    ));
    let foreign = UserSid::new("S-1-5-21-100".into()).expect("other synthetic owner");
    assert!(matches!(
        db.compare_snapshots_for_test(&pair, &foreign, &cancel),
        Err(StorageError::SnapshotScopeUnavailable)
    ));
    assert!(matches!(
        db.compare_snapshots_for_test(&pair, &owner, &AtomicBool::new(true)),
        Err(StorageError::SnapshotCancelled)
    ));
    assert!(db.snapshot().expect("history only").history.is_empty());
    drop(db);
    let db = store(&dir).expect("reopen same historical metadata");
    let saved_sessions = db
        .manual_snapshot_sessions_for_test(app.id, &owner, &cancel)
        .expect("actual manual history reopened");
    assert_eq!(saved_sessions.entries, vec![abandoned, finished]);
    assert!(
        db.manual_snapshot_sessions_for_test(app.id, &foreign, &cancel)
            .is_err()
    );
    let reopened = db
        .compare_snapshots_for_test(&pair, &owner, &cancel)
        .expect("immutable local report after reopen");
    assert_eq!(reopened.counts, report.counts);

    // F09 reuses the actual immutable A graph, even after later observations.
    let disk_request = DiskAnalysisRequest {
        application_id: app.id,
        choice: a,
    };
    let disk = db
        .analyze_saved_disk_for_test(&disk_request, &owner, &cancel)
        .expect("actual recorded single-graph analysis after reopen");
    assert_eq!(disk.choice, a);
    assert_eq!(
        disk.counts,
        DiskRowCounts {
            file_rows: 1,
            directory_rows: 1,
            excluded_registry: 2,
            excluded_shortcut: 0,
            excluded_unsupported: 0
        }
    );
    assert_eq!(disk.coverage.file_origins[0].emitted, 2);
    let DiskAnalysis::Observed(observed) = disk.analysis else {
        panic!("actual qualified root")
    };
    assert_eq!(
        observed.root_label.as_deref(),
        Some(r"C:\Users\Fixture\AppData\Local\SnapshotFixture")
    );
    assert_eq!(observed.files.len(), 1);
    assert_eq!(observed.files[0].label.as_deref(), Some("fixture.bin"));
    assert_eq!(observed.files[0].branch_ordinal, None);
    assert!(observed.branches.is_empty());
    assert_eq!(
        observed.totals,
        DiskTotals::from_file(Some(10), Some(4096), 1)
    );
    assert_eq!(observed.totals, observed.root_files);
    assert_eq!(observed.ambiguous, DiskTotals::default());
    assert!(matches!(
        db.analyze_saved_disk_for_test(&disk_request, &foreign, &cancel),
        Err(StorageError::SnapshotScopeUnavailable)
    ));
    assert!(matches!(
        db.analyze_saved_disk_for_test(&disk_request, &owner, &AtomicBool::new(true)),
        Err(StorageError::SnapshotCancelled)
    ));
    assert!(matches!(
        db.analyze_saved_disk_for_test(
            &DiskAnalysisRequest {
                choice: SnapshotChoice {
                    row_count: a.row_count + 1,
                    ..a
                },
                ..disk_request
            },
            &owner,
            &cancel
        ),
        Err(StorageError::SnapshotChanged)
    ));
    assert!(
        db.snapshot()
            .expect("no operation created by saved analysis")
            .history
            .is_empty()
    );

    // F12 exports only the actual acknowledged, complete redacted A/B report.
    // The local Store rederives it after reopen; no native output writer is run.
    let export_request = SnapshotExportRequest {
        comparison: pair,
        generation: 7,
        format: SnapshotExportFormat::Json,
    };
    let expected = project_snapshot_export(&report).expect("closed redacted projection");
    let packet = db
        .prepare_snapshot_export_for_test(&export_request, &expected, &owner, &cancel)
        .expect("same actual saved pair rederived");
    assert!(packet.document() == &expected);
    let json = encode_snapshot_export(packet.document()).expect("bounded JSON");
    assert_eq!(packet.byte_count() as usize, json.len());
    let text = std::str::from_utf8(&json).expect("actual UTF-8 output");
    for private in [
        "SnapshotFixture",
        "SnapshotValue",
        "S-1-5-21-99",
        "fixture.bin",
        "application_id",
        "object_id",
        "file_id",
        "sha256",
        "registry_key_name",
        "\\Users\\Fixture",
    ] {
        assert!(!text.contains(private), "redacted field escaped: {private}");
    }
    let value: serde_json::Value = serde_json::from_slice(&json).expect("actual JSON format");
    assert_eq!(value["schema_version"], 1);
    assert_eq!(
        value["entries"]
            .as_array()
            .expect("whole actual report")
            .len(),
        4
    );
    let file = value["entries"]
        .as_array()
        .expect("entries")
        .iter()
        .find(|row| row["a"]["kind"] == "file")
        .expect("actual file row");
    assert_eq!(file["a"]["logical_bytes"], "10");
    assert_eq!(file["b"]["logical_bytes"], "20");
    db.verify_snapshot_export_for_test(&packet, &export_request, &owner, &cancel)
        .expect("actual selected historical binding");
    assert!(matches!(
        db.verify_snapshot_export_for_test(
            &packet,
            &SnapshotExportRequest {
                generation: 8,
                ..export_request
            },
            &owner,
            &cancel
        ),
        Err(StorageError::SnapshotChanged)
    ));
    // Every explicitly chosen format is bound to the exact same rederived
    // redacted document, but a stale format cannot consume an acknowledged
    // packet. No picker or native write is run.
    for format in [SnapshotExportFormat::Csv, SnapshotExportFormat::Html] {
        let request = SnapshotExportRequest {
            format,
            ..export_request
        };
        assert!(matches!(
            db.verify_snapshot_export_for_test(&packet, &request, &owner, &cancel),
            Err(StorageError::SnapshotChanged)
        ));
        let prepared = db
            .prepare_snapshot_export_for_test(&request, &expected, &owner, &cancel)
            .expect("same saved actual pair/new output format");
        assert_eq!(prepared.format(), format);
        assert!(prepared.document() == &expected);
        let encoded =
            encode_snapshot_export_as(prepared.document(), format).expect("bounded typed encoding");
        assert_eq!(prepared.byte_count() as usize, encoded.len());
        let output = std::str::from_utf8(&encoded).expect("actual UTF-8 output");
        for private in [
            "SnapshotFixture",
            "SnapshotValue",
            "S-1-5-21-99",
            "fixture.bin",
            "application_id",
            "object_id",
            "file_id",
            "sha256",
            "registry_key_name",
        ] {
            assert!(!output.contains(private));
        }
        db.verify_snapshot_export_for_test(&prepared, &request, &owner, &cancel)
            .expect("exact same-format binding");
        assert!(matches!(
            db.verify_snapshot_export_for_test(&prepared, &export_request, &owner, &cancel),
            Err(StorageError::SnapshotChanged)
        ));
    }
    assert!(matches!(
        db.verify_snapshot_export_for_test(&packet, &export_request, &foreign, &cancel),
        Err(StorageError::SnapshotOwnerUnavailable)
    ));
    assert!(matches!(
        db.verify_snapshot_export_for_test(
            &packet,
            &export_request,
            &owner,
            &AtomicBool::new(true)
        ),
        Err(StorageError::SnapshotCancelled)
    ));
    let mut changed_side = expected.side_a().clone();
    changed_side.observed_at = time(999);
    let changed = SnapshotExportDocument::new(
        changed_side,
        expected.side_b().clone(),
        expected.file_comparability(),
        expected.counts(),
        &report.entries,
    )
    .expect("different otherwise-valid preview");
    assert!(matches!(
        db.prepare_snapshot_export_for_test(&export_request, &changed, &owner, &cancel),
        Err(StorageError::SnapshotChanged)
    ));
    assert!(
        db.snapshot()
            .expect("redacted preparation creates no operation")
            .history
            .is_empty()
    );
}

#[test]
fn package_removal_v23_common_history_and_unresolved_barrier() {
    use rustyclear_domain::*;
    use std::sync::atomic::AtomicBool;
    let dir = fixture();
    let mut db = store(&dir).expect("isolated package journal");
    let owner = UserSid::new("S-1-5-21-1-2-3-1001".into()).expect("synthetic owner");
    let cancelled = AtomicBool::new(false);
    let version = PackageVersion {
        major: 1,
        minor: 0,
        build: 0,
        revision: 0,
    };
    let identity = PackageIdentity {
        full_name: "Fixture.App_1.0.0.0_x64__0123456789abc".into(),
        family_name: "Fixture.App_0123456789abc".into(),
        name: "Fixture.App".into(),
    };
    let metadata = PackageMetadata {
        identity: identity.clone(),
        version: Some(version),
        architecture: PackageArchitecture::X64,
        publisher: Some("CN=Fixture".into()),
        framework: Some(false),
        resource: Some(false),
        bundle: Some(false),
        optional: Some(false),
        development: Some(false),
        signature: PackageSignatureKind::Store,
        status_ok: Some(true),
        location: PackageLocationStatus::Unavailable,
    };
    let mut hidden_identity = metadata.clone();
    hidden_identity.identity = PackageIdentity {
        name: "Fixture.S-1-5-21-99".into(),
        full_name: "Fixture.S-1-5-21-99_1.0.0.0_x64__0123456789abc".into(),
        family_name: "Fixture.S-1-5-21-99_0123456789abc".into(),
    };
    assert!(hidden_identity.validate_owner(&owner).is_ok());
    assert!(!package_removal_saved_eligible(&hidden_identity));
    let scan = |start, finish| PackageScanResult {
        summary: PackageScanSummary {
            id: PackageScanId::new(),
            owner: Some(owner.clone()),
            started_at: Some(time(start)),
            finished_at: Some(time(finish)),
            status: PackageScanStatus::Partial,
            examined: 1,
            emitted: 1,
            duplicates: 0,
            conflicting_observations: 0,
            skipped: 0,
            issues: 1,
            unknown_fields: 1,
        },
        observations: vec![PackageObservation {
            metadata: metadata.clone(),
            install_location: None,
        }],
    };
    let saved = db
        .fixture_commit_package_scan(
            owner.clone(),
            &scan(10, 11),
            None,
            time(12),
            owner.clone(),
            &cancelled,
        )
        .expect("actual synthetic current package");
    let target = PackageDependencyTarget {
        scan_id: saved.summary.id,
        catalogue_revision: saved.revision,
        selected_id: saved.rows[0].id,
    };
    drop(db);
    {
        let conn =
            rusqlite::Connection::open(dir.path().join("state.sqlite3")).expect("nonempty fixture");
        schema::configure(&conn).expect("schema");
        conn.execute_batch("DROP TABLE manual_snapshot_sessions; DROP TABLE quarantine_copy_attempts; DROP TABLE package_removal_attempts; DROP TABLE package_operation_applications; PRAGMA user_version=22;").expect("actual nonempty v22");
    }
    let mut db = store(&dir).expect("v22 migration");
    let facts = PackageRemovalFacts {
        version: Some(version),
        architecture: PackageArchitecture::X64,
        framework: Some(false),
        resource: Some(false),
        bundle: Some(false),
        optional: Some(false),
        development: Some(false),
        stub: Some(false),
        partially_staged: Some(false),
        deployment_in_progress: Some(false),
        servicing: Some(false),
        status_ok: Some(true),
        signature: PackageSignatureKind::Store,
    };
    let proof = |start, finish| {
        let sample = PackageRemovalSample {
            registration: PackageRemovalRegistration::ExactPresent,
            facts: Some(facts.clone()),
            family_examined: 1,
            family_complete: true,
            graph_examined: 1,
            graph_complete: true,
            head_flags: Some(0),
        };
        PackageRemovalProof {
            identity: identity.clone(),
            started_at: time(start),
            finished_at: time(finish),
            samples: [sample.clone(), sample],
        }
    };
    let effects = PackageRemovalEffectsConsent {
        data_loss: true,
        dependency_removal: true,
        app_shutdown: true,
        noncancelable_request: true,
    };
    assert!(
        db.fixture_package_removal_begin(
            &owner,
            target,
            proof(13, 14),
            PackageRemovalEffectsConsent {
                data_loss: false,
                ..effects
            },
            time(15),
            &cancelled
        )
        .is_err()
    );
    let mut other_app = application();
    other_app.id = ApplicationId::new();
    db.put_application(&other_app)
        .expect("ordinary existing app");
    let ordinary_plan = Plan::new(
        PlanId::new(),
        PlanRevision::new(1).expect("rev"),
        other_app.id,
        other_app.scope.clone(),
        PlanMode::Standard,
        time(15),
        time(1000),
        vec![PlanStep {
            index: 0,
            action: PlanAction::Uninstall,
            target: PlanTarget::Application(other_app.id),
            preconditions: vec![
                Precondition::ScopeVerified,
                Precondition::IdentityRevalidated,
                Precondition::ProtectionChecked,
                Precondition::ConfirmationBoundToRevision,
            ],
        }],
    )
    .expect("ordinary plan");
    let attempt = db
        .fixture_package_removal_begin(&owner, target, proof(13, 14), effects, time(15), &cancelled)
        .expect("actual atomic package intent");
    let id = attempt.operation_id();
    let detail = db
        .history_detail(id)
        .expect("actual common History")
        .expect("opened");
    let record = detail
        .package_removal_attempt
        .expect("actual package sidecar");
    assert!(
        record.reconciliation_required
            && record.observation.is_none()
            && detail.standard_attempt.is_none()
    );
    let app = db
        .load_application(record.origin.application_id)
        .expect("bridge")
        .expect("record");
    assert_eq!(app.installation_source, InstallationSource::PackageManager);
    assert_eq!(app.protection, Protection::Unknown);
    assert!(matches!(&app.identity, IdentityKey::Msix { .. }));
    assert!(db.put_application(&app).is_err());
    assert!(db.insert_plan(&ordinary_plan).is_err());
    assert!(
        db.record_outcome(&StepOutcome {
            key: record.origin.key,
            recorded_at: time(18),
            disposition: StepDisposition::Completed {
                change: KnownChange::Changed
            }
        })
        .is_err()
    );
    let observation = PackageRemovalExecutionObservation {
        started_at: Some(time(16)),
        finished_at: Some(time(17)),
        dispatch: PackageRemovalDispatch::Completed {
            extended_error: Some(0),
        },
        api_attempts: 1,
        post_state: PackageRemovalPostState::ExactAbsent,
        post_attempts: 2,
    };
    let known = db
        .fixture_package_removal_finish(attempt, observation, time(18))
        .expect("synthetic known action outcome");
    assert!(!known.reconciliation_required);
    assert_eq!(known.observation, Some(observation));
    assert!(
        db.fixture_package_removal_begin(
            &owner,
            target,
            proof(19, 20),
            effects,
            time(21),
            &cancelled
        )
        .is_err()
    );
    db.insert_plan(&ordinary_plan)
        .expect("global barrier released only for actual resolved outcome");
    let saved = db
        .fixture_commit_package_scan(
            owner.clone(),
            &scan(22, 23),
            Some(saved.revision),
            time(24),
            owner.clone(),
            &cancelled,
        )
        .expect("new actual catalogue observation");
    let target = PackageDependencyTarget {
        scan_id: saved.summary.id,
        catalogue_revision: saved.revision,
        selected_id: saved.rows[0].id,
    };
    let attempt = db
        .fixture_package_removal_begin(&owner, target, proof(25, 26), effects, time(27), &cancelled)
        .expect("new exact immutable origin");
    let interrupted = attempt.operation_id();
    assert_eq!(
        db.history_detail(interrupted)
            .expect("history")
            .expect("detail")
            .package_removal_attempt
            .expect("sidecar")
            .origin
            .application_id,
        app.id
    );
    let rejected = PackageRemovalExecutionObservation {
        started_at: Some(time(28)),
        finished_at: Some(time(29)),
        dispatch: PackageRemovalDispatch::CallRejected { hresult: -1 },
        api_attempts: 1,
        post_state: PackageRemovalPostState::NotChecked,
        post_attempts: 0,
    };
    assert!(
        db.fixture_package_removal_finish(attempt, rejected, time(30))
            .expect("actual call failure remains uncertain")
            .reconciliation_required
    );
    drop(db);
    {
        let conn =
            rusqlite::Connection::open(dir.path().join("state.sqlite3")).expect("nonempty fixture");
        schema::configure(&conn).expect("schema");
        conn.execute_batch("DROP TABLE manual_snapshot_sessions; DROP TABLE quarantine_copy_attempts; PRAGMA user_version=23;")
            .expect("actual nonempty v23 with package history");
    }
    let db = store(&dir).expect("v23 to v24 durable reopen");
    assert_eq!(
        db.history_detail(id)
            .expect("v23 package history")
            .expect("known attempt")
            .package_removal_attempt
            .expect("actual preserved attempt")
            .observation,
        Some(observation)
    );
    assert!(
        db.history_detail(interrupted)
            .expect("v23 package history")
            .expect("unknown attempt")
            .package_removal_attempt
            .expect("actual preserved unresolved attempt")
            .reconciliation_required
    );
    drop(db);
    {
        let conn =
            rusqlite::Connection::open(dir.path().join("state.sqlite3")).expect("nonempty v24");
        schema::configure(&conn).expect("schema");
        conn.execute_batch("DROP TABLE manual_snapshot_sessions; PRAGMA user_version=24;")
            .expect("actual v24 package history retained");
    }
    let db = store(&dir).expect("v24 to v25 durable reopen");
    assert_eq!(
        db.history_detail(id)
            .expect("history")
            .expect("old detail")
            .package_removal_attempt
            .expect("immutable old sidecar")
            .observation,
        Some(observation)
    );
    assert!(
        db.history_detail(interrupted)
            .expect("history")
            .expect("detail")
            .package_removal_attempt
            .expect("uncertain sidecar")
            .reconciliation_required
    );
    assert!(crate::review::ensure_no_unresolved_standard(&db.connection).is_err());
}
