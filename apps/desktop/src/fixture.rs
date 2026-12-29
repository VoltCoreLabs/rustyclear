//! Ignored native UI fixture, compiled only in tests. No real inventory.
use crate::inventory::{Catalog, query::IndexedApplication};
use rustyclear_domain::{
    Application, ApplicationId, ApplicationScope, Architecture, IdentityKey, InstallationSource,
    InstallationType, MetadataSource, ObservedDate, ObservedSize, Protection, RegistryHive,
    RegistryView, SignatureStatus, TimestampMs, WindowsText,
};
use rustyclear_storage::{InventoryDetails, InventoryItem, InventorySource};
use std::sync::Arc;
fn assert_isolated() {
    let token = std::env::var("RUSTYCLEAR_QA_PROFILE").expect("isolated QA token required");
    let uuid = token.strip_prefix("qa-rustyclear-").expect("QA prefix");
    assert!(
        uuid.len() == 36
            && uuid
                .bytes()
                .enumerate()
                .all(|(i, b)| if matches!(i, 8 | 13 | 18 | 23) {
                    b == b'-'
                } else {
                    b.is_ascii_digit() || matches!(b, b'a'..=b'f')
                })
    );
}
fn catalog() -> Catalog {
    let at = TimestampMs::new(1_700_000_000_000).unwrap();
    let date = TimestampMs::new(1_600_000_000_000).unwrap();
    Arc::new(
        (0..10_000)
            .map(|i| {
                let key = WindowsText::new(
                    format!("Software\\RustyClearSynthetic\\App{i:05}")
                        .encode_utf16()
                        .collect(),
                )
                .unwrap();
                let path = WindowsText::new(
                    format!("C:\\RustyClearSynthetic\\App{i:05}")
                        .encode_utf16()
                        .collect(),
                )
                .unwrap();
                let application = Application {
                    id: ApplicationId::new(),
                    identity: IdentityKey::Arp {
                        hive: RegistryHive::Machine,
                        view: RegistryView::View64,
                        key,
                    },
                    name: format!("Синтетическое приложение {i:05}"),
                    version: Some(format!("{}.{}", i / 100 + 1, i % 100)),
                    publisher: Some(
                        if i % 2 == 0 {
                            "Тестовый издатель А"
                        } else {
                            "Тестовый издатель Б"
                        }
                        .into(),
                    ),
                    architecture: if i % 2 == 0 {
                        Architecture::X64
                    } else {
                        Architecture::X86
                    },
                    installation_type: InstallationType::Win32,
                    installation_source: InstallationSource::Arp,
                    scope: ApplicationScope::Machine,
                    install_location: Some(path),
                    executable: None,
                    signature: SignatureStatus::Unknown,
                    estimated_size: Some(ObservedSize {
                        bytes: 1_048_576 * (i as u64 + 1),
                        source: MetadataSource::Arp,
                    }),
                    installation_date: Some(ObservedDate {
                        timestamp: date,
                        source: MetadataSource::Arp,
                    }),
                    observed_at: at,
                    protection: Protection::Unknown,
                    claims: Vec::new(),
                    dependencies: Vec::new(),
                };
                IndexedApplication::new(InventoryItem {
                    application,
                    sources: vec![InventorySource::ArpMachine64],
                    stable_id: false,
                    observation: None,
                    details: InventoryDetails::default(),
                })
            })
            .collect(),
    )
}
#[test]
#[ignore = "Explicit native fixture, isolated QA profile only"]
fn native_synthetic_catalog_fixture() {
    assert_isolated();
    assert_eq!(
        crate::run_desktop(catalog(), crate::app::Page::Programs),
        std::process::ExitCode::SUCCESS
    );
}

/// Actual isolated SQLite history, written through journal contracts only.
/// No native scan, action, filesystem target, or clipboard is invoked.
fn seed_history() {
    use rustyclear_domain::{
        ActualChange, FailureKind, FailureStage, KnownChange, NativeErrorCode, OperationFailure,
        OperationHeader, OperationId, OperationStatus, Plan, PlanAction, PlanId, PlanMode,
        PlanRevision, PlanStep, PlanTarget, StepDisposition, StepIntent, StepKey, StepOutcome,
    };
    use rustyclear_storage::Store;
    use std::num::NonZeroU32;
    let at = |value| TimestampMs::new(1_700_000_000_000 + value).unwrap();
    let make_id = |value: u32| format!("00000000-0000-4000-8000-{value:012x}");
    let expected = [300, 301, 302].map(|value| OperationId::parse_str(&make_id(value)).unwrap());
    // The Store itself validates the narrow existing QA profile directory;
    // the token is required before this call and no user profile fallback exists.
    let mut store = Store::open_current_user().expect("isolated history profile");
    let existing = store
        .history_page_after(None, 4)
        .expect("isolated history page");
    if !existing.rows.is_empty() {
        assert_eq!(existing.rows.len(), expected.len());
        assert!(
            existing
                .rows
                .iter()
                .all(|row| expected.contains(&row.operation_id))
        );
        return;
    }
    let application = Application {
        id: ApplicationId::parse_str(&make_id(100)).unwrap(),
        identity: IdentityKey::Arp {
            hive: RegistryHive::Machine,
            view: RegistryView::View64,
            key: WindowsText::new(
                "Software\\RustyClearSynthetic\\HistoryFixture"
                    .encode_utf16()
                    .collect(),
            )
            .unwrap(),
        },
        name: "RustyClear QA · синтетическая программа".into(),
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
        observed_at: at(0),
        protection: Protection::Unknown,
        claims: vec![],
        dependencies: vec![],
    };
    store
        .put_application(&application)
        .expect("synthetic application record");
    for (index, id) in expected.into_iter().enumerate() {
        let base = index as i64 * 100;
        let plan = Plan::new(
            PlanId::parse_str(&make_id(200 + index as u32)).unwrap(),
            PlanRevision::new(1).unwrap(),
            application.id,
            ApplicationScope::Machine,
            PlanMode::Standard,
            at(base + 1),
            at(base + 99),
            vec![PlanStep {
                index: 0,
                action: PlanAction::Review,
                target: PlanTarget::Application(application.id),
                preconditions: vec![],
            }],
        )
        .expect("synthetic plan");
        store.insert_plan(&plan).expect("record plan");
        let header = OperationHeader::new(id, &plan, at(base + 2)).unwrap();
        store
            .begin_operation(&header)
            .expect("record operation only");
        store
            .transition_operation(id, OperationStatus::Preparing, at(base + 3))
            .unwrap();
        let key = StepKey {
            operation_id: id,
            step_index: 0,
            attempt: NonZeroU32::MIN,
        };
        store
            .record_intent(&StepIntent {
                key,
                recorded_at: at(base + 4),
            })
            .unwrap();
        match index {
            0 => {
                store
                    .record_outcome(&StepOutcome {
                        key,
                        recorded_at: at(base + 5),
                        disposition: StepDisposition::Completed {
                            change: KnownChange::Unchanged,
                        },
                    })
                    .unwrap();
                for (offset, status) in [
                    (6, OperationStatus::AwaitingConfirmation),
                    (7, OperationStatus::Verifying),
                    (8, OperationStatus::Completed),
                ] {
                    store
                        .transition_operation(id, status, at(base + offset))
                        .unwrap();
                }
            }
            1 => {
                let failure = OperationFailure {
                    kind: FailureKind::AccessDenied,
                    code: Some(NativeErrorCode::Win32(5)),
                    stage: FailureStage::Preparing,
                };
                store
                    .record_outcome(&StepOutcome {
                        key,
                        recorded_at: at(base + 5),
                        disposition: StepDisposition::Failed {
                            failure,
                            change: ActualChange::Unchanged,
                        },
                    })
                    .unwrap();
                store
                    .transition_operation_with_failure(
                        id,
                        OperationStatus::Failed,
                        at(base + 6),
                        Some(failure),
                    )
                    .unwrap();
            }
            _ => {} // Intent only: legitimate unresolved record, never replayed.
        }
    }
}

#[test]
#[ignore = "Explicit native history fixture, isolated QA profile only"]
fn native_synthetic_history_fixture() {
    assert_isolated();
    seed_history();
    assert_eq!(
        crate::run_desktop(Arc::new(Vec::new()), crate::app::Page::History),
        std::process::ExitCode::SUCCESS
    );
}
