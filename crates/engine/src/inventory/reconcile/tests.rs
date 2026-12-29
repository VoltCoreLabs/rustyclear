use super::*;
use rustyclear_windows::discovery::{
    ArpValue, DiscoverySource, MsiProperty, MsiRecord, RawRegistryValue,
};

fn wide(value: &str) -> WindowsText {
    WindowsText::new(value.encode_utf16().collect()).expect("fixture text")
}
fn text(property: P, value: &str) -> ArpValue {
    let bytes = value
        .encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect();
    ArpValue {
        property,
        value: RawRegistryValue::new(1, bytes).expect("fixture value"),
    }
}
fn dword(property: P, value: u32) -> ArpValue {
    ArpValue {
        property,
        value: RawRegistryValue::new(4, value.to_le_bytes().to_vec()).expect("fixture DWORD"),
    }
}
fn at() -> TimestampMs {
    TimestampMs::new(1_800_000_000_000).expect("time")
}
fn arp(hive: RegistryHive, view: RegistryView, key: &str, source: DiscoverySource) -> Observation {
    Observation::from_native(
        DiscoveryRecord::Arp(ArpRecord {
            source,
            identity: IdentityKey::Arp {
                hive,
                view,
                key: wide(key),
            },
            unavailable: vec![P::SystemComponent],
            values: vec![
                text(P::DisplayName, "Same display name"),
                text(P::InstallDate, "20240229"),
                text(P::UninstallString, "inert fixture command"),
                text(P::InstallLocation, "C:\\Fixture"),
                dword(P::WindowsInstaller, 1),
                dword(P::EstimatedSize, 42),
                dword(P::NoRemove, 1),
            ],
        }),
        at(),
    )
    .expect("observation")
}
fn msi(code: Uuid, context: MsiContext, source: DiscoverySource) -> Observation {
    Observation::from_native(
        DiscoveryRecord::Msi(MsiRecord {
            source,
            identity: IdentityKey::Msi {
                product_code: code,
                context,
            },
            unavailable: vec![MsiProperty::Publisher],
            product_name: Some(wide("Same display name")),
            version: Some(wide("1.0")),
            publisher: None,
            install_location: None,
            install_date: None,
            url_info_about: None,
            template: Some(rustyclear_windows::metadata::MsiTemplateEvidence {
                architecture: Architecture::X64,
                package: rustyclear_windows::metadata::FileStamp {
                    identity: rustyclear_domain::FileIdentity {
                        volume_serial: 1,
                        file_id: [1; 16],
                    },
                    logical_size: 1024,
                    last_write: 1,
                },
            }),
        }),
        at(),
    )
    .expect("msi observation")
}

#[test]
fn exact_registered_product_merges_but_name_and_view_never_define_identity() {
    use DiscoverySource as S;
    let mut catalog = Catalog::default();
    let code = Uuid::new_v4();
    let key = format!("Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{{{code}}}");
    catalog.add(arp(
        RegistryHive::Machine,
        RegistryView::View64,
        &key,
        S::ArpMachine64,
    ));
    catalog.add(msi(code, MsiContext::Machine, S::MsiMachine));
    catalog.add(arp(
        RegistryHive::Machine,
        RegistryView::View64,
        "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Other",
        S::ArpMachine64,
    ));
    catalog.add(arp(
        RegistryHive::Machine,
        RegistryView::View64,
        "software\\microsoft\\windows\\currentversion\\uninstall\\other",
        S::ArpMachine64,
    ));
    catalog.add(arp(
        RegistryHive::Machine,
        RegistryView::View32,
        "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Other",
        S::ArpMachine32,
    ));
    let (records, ambiguous, omitted) = catalog.finish(&AtomicBool::new(false), true);
    assert_eq!(records.len(), 3);
    assert_eq!((ambiguous, omitted.total()), (0, 0));
    let merged = records
        .iter()
        .find(|r| matches!(r.application.identity, IdentityKey::Msi { .. }))
        .expect("verified product");
    assert_eq!(merged.observations.len(), 2);
    assert_eq!(
        merged
            .application
            .estimated_size
            .as_ref()
            .expect("estimate")
            .bytes,
        42 * 1024
    );
    assert_eq!(merged.application.protection, Protection::Protected);
    assert_eq!(merged.application.architecture, Architecture::X64);
    assert_eq!(
        merged.details.architecture_origin,
        Some(ArchitectureOrigin::MsiSummaryTemplate)
    );
    assert_eq!(
        merged.details.no_remove(),
        rustyclear_storage::RegistrationFlag::Set
    );
    assert_eq!(
        merged.details.system_component(),
        rustyclear_storage::RegistrationFlag::Unknown
    );
    let reg = merged
        .details
        .registrations
        .iter()
        .find(|r| matches!(r.identity, IdentityKey::Arp { .. }))
        .expect("ARP metadata");
    use rustyclear_storage::{RegistrationField as F, RegistrationState as V};
    assert_eq!(reg.fields.len(), 15);
    assert!(matches!(
        reg.field(F::UninstallString),
        Some(V::Text {
            safe_text: None,
            ..
        })
    ));
    assert!(matches!(
        reg.field(F::SystemComponent),
        Some(V::Unavailable)
    ));
    assert!(matches!(reg.field(F::DisplayIcon), Some(V::Missing)));
    let msi = merged
        .details
        .registrations
        .iter()
        .find(|r| matches!(r.identity, IdentityKey::Msi { .. }))
        .expect("MSI metadata");
    assert!(matches!(msi.field(F::Publisher), Some(V::Unavailable)));
    assert!(matches!(msi.field(F::InstallDate), Some(V::Missing)));
    assert!(
        records
            .iter()
            .filter(|row| matches!(row.application.identity, IdentityKey::Arp { .. }))
            .all(|row| row.application.architecture == Architecture::Unknown)
    );
    assert!(merged.application.executable.is_none());
    assert!(merged.application.installation_date.is_some());
    assert!(date(Some(&wide("20230229")), MetadataSource::Arp, at()).is_none());
}

#[test]
fn ambiguous_managed_unmanaged_scope_stays_separate_and_cancel_stops() {
    use DiscoverySource as S;
    let code = Uuid::new_v4();
    let sid = UserSid::new("S-1-5-21-1-2-3-1001".into()).expect("synthetic SID");
    let mut catalog = Catalog::default();
    catalog.add(arp(
        RegistryHive::User(sid.clone()),
        RegistryView::Shared,
        &format!("Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{{{code}}}"),
        S::ArpCurrentUser,
    ));
    catalog.add(msi(
        code,
        MsiContext::UserManaged(sid.clone()),
        S::MsiUserManaged,
    ));
    catalog.add(msi(
        code,
        MsiContext::UserUnmanaged(sid),
        S::MsiUserUnmanaged,
    ));
    catalog.add(msi(code, MsiContext::Machine, S::MsiMachine));
    let (records, ambiguous, _) = catalog.finish(&AtomicBool::new(false), true);
    assert_eq!(records.len(), 4);
    assert_eq!(ambiguous, 1);
    let sid = UserSid::new("S-1-5-21-1-2-3-1001".into()).expect("synthetic SID");
    let mut partial = Catalog::default();
    partial.add(arp(
        RegistryHive::User(sid.clone()),
        RegistryView::Shared,
        &format!("Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{{{code}}}"),
        S::ArpCurrentUser,
    ));
    partial.add(msi(code, MsiContext::UserManaged(sid), S::MsiUserManaged));
    let (rows, ambiguous, _) = partial.finish(&AtomicBool::new(false), false);
    assert_eq!((rows.len(), ambiguous), (2, 1));
    let mut catalog = Catalog::default();
    catalog.add(msi(code, MsiContext::Machine, S::MsiMachine));
    assert!(catalog.finish(&AtomicBool::new(true), true).0.is_empty());
}

#[test]
fn omissions_are_counted_by_reason_without_synthetic_rows() {
    let mut catalog = Catalog::default();
    let observation = Observation::from_native(
        DiscoveryRecord::Arp(ArpRecord {
            source: DiscoverySource::ArpMachine64,
            identity: IdentityKey::Arp {
                hive: RegistryHive::Machine,
                view: RegistryView::View64,
                key: wide(r"Software\Microsoft\Windows\CurrentVersion\Uninstall\Unnamed"),
            },
            unavailable: vec![],
            values: vec![text(P::Publisher, "Fixture publisher")],
        }),
        at(),
    )
    .expect("observation");
    catalog.add(observation);
    catalog.omit_invalid(1);
    let (records, ambiguous, omissions) = catalog.finish(&AtomicBool::new(false), true);
    assert!(records.is_empty());
    assert_eq!(ambiguous, 0);
    assert_eq!(
        (
            omissions.unnamed,
            omissions.invalid,
            omissions.limited,
            omissions.total()
        ),
        (1, 1, 0, 2)
    );
}
