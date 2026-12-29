use super::*;
use rustyclear_windows::discovery::{ArpValue, DiscoverySource, MsiRecord, RawRegistryValue};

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
            product_name: Some(wide("Same display name")),
            version: Some(wide("1.0")),
            publisher: None,
            install_location: None,
            install_date: None,
            url_info_about: None,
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
    assert_eq!((ambiguous, omitted), (0, 0));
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
    assert_eq!(merged.application.architecture, Architecture::Unknown);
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
