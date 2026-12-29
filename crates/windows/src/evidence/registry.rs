//! Exact current ARP key/direct value metadata and minimal MSI/ARP root proof.
//! No raw registry value buffers here; only existing scoped InstallLocation
//! reader is used transiently to revalidate the declared filesystem root.
use super::limits::{Scan, observed_now};
use crate::discovery::{SelectedArp, open_selected_arp, registry_key_order, selected_msi_snapshot};
use rustyclear_domain::{
    EvidenceCoverageStatus as Status, EvidenceNativeEvent, EvidenceNativeObject,
    EvidenceObjectKind as Kind, EvidenceOrigin as Origin, EvidenceOriginReason as Reason,
    EvidenceScanScope, EvidenceSourceKind as Source, EvidenceValueRead, IdentityKey,
    ObjectLocation, ObjectSnapshot, RegistryLinkProof, RegistryValueName, WindowsText,
};
use std::{cmp::Ordering, collections::HashSet, ops::ControlFlow};
use windows::{
    Win32::{
        Foundation::{ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, FILETIME},
        System::Registry::{HKEY, REG_VALUE_TYPE, RegEnumValueW, RegQueryInfoKeyW},
    },
    core::PWSTR,
};
const SOURCE: Source = Source::Registration;
const MAX_VALUE_NAME_UNITS: usize = 2048;
const MAX_VALUES_PER_KEY: u32 = 512;

pub(super) struct RegistrationResult {
    pub status: Status,
    pub reason: Reason,
    pub root_confirmed: bool,
    /// Exact actual current principal registration, not an alias or root hint.
    pub primary_current: bool,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Stamp {
    subkeys: u32,
    values: u32,
    last_write: u64,
}
pub(super) fn stamp(key: HKEY) -> Option<Stamp> {
    let mut time = FILETIME::default();
    let mut subkeys = 0;
    let mut values = 0;
    // SAFETY: exact opened selected key, initialized metadata output only.
    let code = unsafe {
        RegQueryInfoKeyW(
            key,
            None,
            None,
            None,
            Some(&mut subkeys),
            None,
            None,
            Some(&mut values),
            None,
            None,
            None,
            Some(&mut time),
        )
    };
    (code == ERROR_SUCCESS).then_some(Stamp {
        subkeys,
        values,
        last_write: (u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime),
    })
}
pub(super) fn snapshot(bytes: Option<u64>) -> Option<ObjectSnapshot> {
    Some(ObjectSnapshot {
        observed_at: observed_now()?,
        logical_bytes: bytes,
        allocated_bytes: None,
        content_sha256: None,
    })
}
fn same_arp(a: &IdentityKey, b: &IdentityKey) -> bool {
    match (a, b) {
        (
            IdentityKey::Arp {
                hive: h1,
                view: v1,
                key: k1,
            },
            IdentityKey::Arp {
                hive: h2,
                view: v2,
                key: k2,
            },
        ) => h1 == h2 && v1 == v2 && registry_key_order(k1, k2) == Ok(Ordering::Equal),
        _ => false,
    }
}
enum ValueFailure {
    Unavailable,
    Limit,
}
fn value_metadata(
    key: HKEY,
    index: u32,
) -> Result<Option<(RegistryValueName, u32, u32)>, ValueFailure> {
    let mut name = vec![0u16; MAX_VALUE_NAME_UNITS];
    let mut units = name.len() as u32;
    let mut kind = REG_VALUE_TYPE::default();
    let mut bytes = 0u32;
    // SAFETY: real exact selected key, bounded writable name buffer and type/size
    // slots. lpData is NULL: never fetch raw value contents, regardless of type.
    let status = unsafe {
        RegEnumValueW(
            key,
            index,
            Some(PWSTR(name.as_mut_ptr())),
            &mut units,
            None,
            Some(&mut kind),
            None,
            Some(&mut bytes),
        )
    };
    if status == ERROR_NO_MORE_ITEMS {
        return Ok(None);
    }
    if status == ERROR_MORE_DATA {
        return Err(ValueFailure::Limit);
    }
    if status != ERROR_SUCCESS {
        return Err(ValueFailure::Unavailable);
    }
    let count = units as usize;
    if count >= name.len() || name[count] != 0 || name[..count].contains(&0) {
        return Err(ValueFailure::Unavailable);
    }
    let value = if count == 0 {
        RegistryValueName::Default
    } else {
        name.truncate(count);
        RegistryValueName::Named(WindowsText::new(name).map_err(|_| ValueFailure::Unavailable)?)
    };
    Ok(Some((value, kind.0, bytes)))
}
fn read_locator<F: FnMut(EvidenceNativeEvent) -> ControlFlow<()>>(
    selected: &SelectedArp,
    scan: &mut Scan<'_, F>,
) -> Result<Option<WindowsText>, ()> {
    let cancel = scan.cancel();
    let deadline = scan.native_deadline();
    selected.install_location(
        cancel,
        deadline,
        scan.proof_tally(Origin::ExactRegistration),
    )
}
fn scan_key<F: FnMut(EvidenceNativeEvent) -> ControlFlow<()>>(
    identity: &IdentityKey,
    selected: &SelectedArp,
    read_location: bool,
    scan: &mut Scan<'_, F>,
) -> Result<(Option<WindowsText>, bool, Stamp), ()> {
    let IdentityKey::Arp { hive, view, key } = identity else {
        return Err(());
    };
    if !scan.checkpoint() {
        return Err(());
    }
    let handle = selected.handle().ok_or(())?;
    let before = stamp(handle).ok_or(())?;
    let location = if read_location {
        read_locator(selected, scan)?
    } else {
        None
    };
    if !scan.observe(SOURCE) {
        return Err(());
    }
    let key_snapshot = snapshot(None).ok_or_else(|| scan.skip(SOURCE))?;
    let can_continue = scan.push(EvidenceNativeObject {
        source: SOURCE,
        kind: Kind::RegistryKey,
        location: ObjectLocation::RegistryKey {
            hive: hive.clone(),
            view: *view,
            key: key.clone(),
        },
        snapshot: key_snapshot,
        link_count: None,
        origins: vec![Origin::ExactRegistration],
        registry_proof: Some(RegistryLinkProof::SelectedRegistration),
        value_read: None,
        file_origin: None,
        shortcut_proof: None,
    });
    // Child subkeys aren't recursively inspected in this explicit direct-value
    // source. Record the omission rather than claiming the whole subtree.
    if before.subkeys > 0 {
        scan.issue(SOURCE);
    }
    let mut limited = before.values > MAX_VALUES_PER_KEY;
    let mut names = HashSet::new();
    for index in 0..before.values.min(MAX_VALUES_PER_KEY) {
        if !can_continue || !scan.observe(SOURCE) {
            break;
        }
        let (value, value_type, bytes) = match value_metadata(handle, index) {
            Ok(Some(meta)) => meta,
            Ok(None) => {
                scan.skip(SOURCE);
                scan.invalidate_binding(SOURCE);
                return Err(());
            }
            Err(failure) => {
                if matches!(failure, ValueFailure::Limit) {
                    limited = true;
                }
                scan.skip(SOURCE);
                continue;
            }
        };
        // Exact duplicates/changed indexes indicate instability; no double row.
        let unique = match &value {
            RegistryValueName::Default => Vec::new(),
            RegistryValueName::Named(name) => name.as_wide().to_vec(),
        };
        if !names.insert(unique) {
            scan.skip(SOURCE);
            continue;
        }
        let Some(snapshot) = snapshot(Some(u64::from(bytes))) else {
            scan.skip(SOURCE);
            continue;
        };
        if !scan.push(EvidenceNativeObject {
            source: SOURCE,
            kind: Kind::RegistryValue,
            location: ObjectLocation::RegistryValue {
                hive: hive.clone(),
                view: *view,
                key: key.clone(),
                value,
                value_type,
            },
            snapshot,
            link_count: None,
            origins: vec![Origin::ExactRegistration],
            registry_proof: Some(RegistryLinkProof::SelectedRegistration),
            value_read: Some(EvidenceValueRead::MetadataOnly),
            file_origin: None,
            shortcut_proof: None,
        }) {
            break;
        }
    }
    if before.values > MAX_VALUES_PER_KEY {
        scan.issue(SOURCE);
    }
    let stable = scan.binding_checkpoint()
        && selected.still_ordinary(scan.cancel(), scan.native_deadline())
        && stamp(handle) == Some(before)
        && (!read_location || read_locator(selected, scan).is_ok_and(|value| value == location))
        && stamp(handle) == Some(before)
        && scan.binding_checkpoint();
    if !stable {
        scan.invalidate_binding(SOURCE);
        return Err(());
    }
    Ok((location, limited, before))
}
struct CheckedRegistration {
    location: Option<WindowsText>,
    limited: bool,
    arp: Option<(SelectedArp, Stamp)>,
}
fn read_registration<F: FnMut(EvidenceNativeEvent) -> ControlFlow<()>>(
    identity: &IdentityKey,
    read_location: bool,
    scan: &mut Scan<'_, F>,
) -> Result<CheckedRegistration, ()> {
    if !scan.checkpoint() {
        return Err(());
    }
    match identity {
        IdentityKey::Arp { .. } => {
            let selected = open_selected_arp(identity, scan.cancel(), scan.native_deadline())?;
            let (location, limited, before) = scan_key(identity, &selected, read_location, scan)?;
            Ok(CheckedRegistration {
                location,
                limited,
                arp: Some((selected, before)),
            })
        }
        IdentityKey::Msi { .. } => Ok(CheckedRegistration {
            location: selected_msi_snapshot(
                identity,
                scan.cancel(),
                scan.native_deadline(),
                read_location,
            )?,
            limited: false,
            arp: None,
        }),
        _ => Err(()),
    }
}

pub(super) fn scan<F: FnMut(EvidenceNativeEvent) -> ControlFlow<()>>(
    scope: &EvidenceScanScope,
    scan: &mut Scan<'_, F>,
) -> RegistrationResult {
    let hint = scope.application.install_location.as_ref();
    let read_location = hint.is_some();
    let primary = &scope.application.identity;
    // First establish the *selected* exact current principal registration.
    // Aliases are never independently enough to attach records to a stale app.
    let primary_record = match read_registration(primary, read_location, scan) {
        Ok(record) => record,
        Err(_) => {
            scan.issue(SOURCE);
            return RegistrationResult {
                status: Status::Unavailable,
                reason: Reason::ScopeUnavailable,
                root_confirmed: false,
                primary_current: false,
            };
        }
    };
    let primary_matches = read_location && primary_record.location.as_ref() == hint;
    let mut all_current = true;
    if read_location && primary_record.location.is_some() && !primary_matches {
        scan.issue(SOURCE);
        all_current = false;
    }
    let mut limited = primary_record.limited;
    let mut arp_count = primary_record.arp.is_some() as usize;
    let mut seen = vec![primary];
    for identity in scope
        .registrations
        .iter()
        .filter(|identity| *identity != primary)
    {
        if !scan.checkpoint() {
            all_current = false;
            break;
        }
        if seen.iter().any(|other| same_arp(identity, other)) {
            all_current = false;
            scan.issue(SOURCE);
            continue;
        }
        seen.push(identity);
        // If registry-only was explicitly requested, or the exact primary has
        // no matching root, don't fetch unnecessary alias InstallLocation data.
        match read_registration(identity, primary_matches && all_current, scan) {
            Ok(record) => {
                limited |= record.limited;
                arp_count += record.arp.is_some() as usize;
                if record
                    .location
                    .as_ref()
                    .is_some_and(|location| Some(location) != hint)
                {
                    all_current = false;
                    scan.issue(SOURCE);
                }
            }
            Err(_) => {
                all_current = false;
                scan.issue(SOURCE);
            }
        }
    }
    // Prove the same selected key is still current after alias observations. For
    // a registry-only request, this checks held stamps/link metadata or actual
    // installed MSI context/state only, never raw InstallLocation.
    let primary_stable = scan.binding_checkpoint()
        && match &primary_record.arp {
            Some((selected, before)) => {
                selected.still_ordinary(scan.cancel(), scan.native_deadline())
                    && selected.handle().and_then(stamp) == Some(*before)
                    && (!read_location
                        || read_locator(selected, scan)
                            .is_ok_and(|location| location == primary_record.location))
                    && selected.handle().and_then(stamp) == Some(*before)
            }
            None => selected_msi_snapshot(
                primary,
                scan.cancel(),
                scan.native_deadline(),
                read_location,
            )
            .is_ok_and(|location| location == primary_record.location),
        }
        && scan.binding_checkpoint();
    if !primary_stable {
        scan.invalidate_binding(SOURCE);
        all_current = false;
    }
    RegistrationResult {
        status: if arp_count == 0 {
            Status::Unavailable
        } else if limited {
            Status::Truncated
        } else {
            Status::Complete
        },
        reason: if arp_count == 0 {
            Reason::NoExactAnchor
        } else if limited {
            Reason::Limit
        } else {
            Reason::Completed
        },
        root_confirmed: all_current && primary_matches && primary_stable,
        primary_current: primary_stable,
    }
}

/// Recheck the exact selected current registration/location immediately before and
/// after the tree walk; this does not prove atomic registry/filesystem state.
fn verify_root_with<F: FnMut(EvidenceNativeEvent) -> ControlFlow<()>>(
    scope: &EvidenceScanScope,
    scan: &mut Scan<'_, F>,
    final_check: bool,
) -> bool {
    let Some(hint) = scope.application.install_location.as_ref() else {
        return false;
    };
    let mut matched_primary = false;
    for identity in &scope.registrations {
        if !(if final_check {
            scan.binding_checkpoint()
        } else {
            scan.checkpoint()
        }) {
            return false;
        }
        let cancel = scan.cancel();
        let deadline = scan.native_deadline();
        let result = match identity {
            IdentityKey::Arp { .. } => {
                open_selected_arp(identity, cancel, deadline).and_then(|key| {
                    let before = stamp(key.handle().ok_or(())?).ok_or(())?;
                    let location = read_locator(&key, scan)?;
                    if !key.still_ordinary(cancel, deadline)
                        || stamp(key.handle().ok_or(())?) != Some(before)
                    {
                        return Err(());
                    }
                    Ok(location)
                })
            }
            IdentityKey::Msi { .. } => selected_msi_snapshot(identity, cancel, deadline, true),
            _ => Err(()),
        };
        let Ok(location) = result else {
            return false;
        };
        if let Some(location) = location {
            if &location != hint {
                return false;
            }
            if identity == &scope.application.identity {
                matched_primary = true;
            }
        }
    }
    matched_primary
        && if final_check {
            scan.binding_checkpoint()
        } else {
            scan.checkpoint()
        }
}
pub(super) fn verify_root<F: FnMut(EvidenceNativeEvent) -> ControlFlow<()>>(
    scope: &EvidenceScanScope,
    scan: &mut Scan<'_, F>,
) -> bool {
    verify_root_with(scope, scan, false)
}
pub(super) fn verify_root_final<F: FnMut(EvidenceNativeEvent) -> ControlFlow<()>>(
    scope: &EvidenceScanScope,
    scan: &mut Scan<'_, F>,
) -> bool {
    verify_root_with(scope, scan, true)
}
