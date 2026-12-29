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
        crate::run_desktop(catalog()),
        std::process::ExitCode::SUCCESS
    );
}
