//! In-memory comparison of two accepted historical metadata packets.
//! No provider, registry or filesystem query. The sole Windows operation is
//! ordinal comparison of already recorded UTF-16 registry strings.
use super::snapshots::SnapshotRowWitness;
use crate::StorageError;
use rustyclear_domain::{
    EvidenceFileOrigin, EvidenceObjectKind, EvidenceOrigin, FileIdentity, MAX_EVIDENCE_OBJECTS,
    MAX_EVIDENCE_PATH_UNITS, ObjectLocation, RegistryHive, RegistryValueName, RegistryView,
    SnapshotCapturedOrigin, SnapshotDiffDisposition as D, SnapshotDiffEntry,
    SnapshotFileComparability, SnapshotIncomparableReason as R, SnapshotLocationLabel,
    SnapshotRecordedRow, SnapshotValueLabel, WindowsText, snapshot_label_safe,
    snapshot_literal_file_path_valid,
};
use std::{
    cmp::Ordering,
    collections::{HashMap, HashSet},
    sync::atomic::{AtomicBool, Ordering as AtomicOrdering},
    time::{Duration, Instant},
};

const MAX_LABEL_UNITS: usize = 4096;
const MAX_WORK: Duration = Duration::from_secs(20);

struct Budget<'a> {
    deadline: Instant,
    cancel: &'a AtomicBool,
}
impl Budget<'_> {
    fn check(&self) -> Result<(), StorageError> {
        if self.cancel.load(AtomicOrdering::Acquire) {
            Err(StorageError::SnapshotCancelled)
        } else if Instant::now() >= self.deadline {
            Err(StorageError::SnapshotLimit)
        } else {
            Ok(())
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Side {
    A,
    B,
}
#[derive(Clone, Copy)]
struct Item<'a> {
    side: Side,
    row: &'a SnapshotRowWitness,
}
fn bad_shape() -> StorageError {
    StorageError::CorruptDatabase
}
fn add_units(total: &mut usize, text: &WindowsText) -> Result<(), StorageError> {
    *total = total
        .checked_add(text.as_wide().len())
        .filter(|&count| count <= MAX_EVIDENCE_PATH_UNITS)
        .ok_or(StorageError::SnapshotLimit)?;
    Ok(())
}
fn ordinary_origin(origin: &SnapshotCapturedOrigin) -> bool {
    matches!(
        origin,
        SnapshotCapturedOrigin::File(
            EvidenceFileOrigin::StandardInstallRoot | EvidenceFileOrigin::SelectedLocalLowRoot
        )
    )
}
fn registry_origin(origin: &SnapshotCapturedOrigin) -> bool {
    matches!(
        origin,
        SnapshotCapturedOrigin::Registry(
            EvidenceOrigin::ExactRegistration | EvidenceOrigin::AppPaths
        )
    )
}

/// Independent compact bound and shape check, not an OS qualification.
/// Duplicate logical keys/physical IDs are retained for further explicit
/// ambiguity classification, not mistaken for duplicate DB row indices.
fn inspect_side(
    rows: &[SnapshotRowWitness],
    budget: &Budget<'_>,
) -> Result<HashMap<FileIdentity, u8>, StorageError> {
    if rows.len() > MAX_EVIDENCE_OBJECTS {
        return Err(StorageError::SnapshotLimit);
    }
    let mut ordinals = HashSet::new();
    let mut objects = HashSet::new();
    let mut physical = HashMap::<FileIdentity, u8>::new();
    let mut units = 0;
    for row in rows {
        budget.check()?;
        if !ordinals.insert(row.ordinal) || !objects.insert(row.object_id) {
            return Err(bad_shape());
        }
        match &row.location {
            ObjectLocation::File { path, identity, .. }
                if ordinary_origin(&row.origin)
                    && matches!(
                        row.metadata.kind,
                        EvidenceObjectKind::File | EvidenceObjectKind::Directory
                    ) =>
            {
                add_units(&mut units, path)?;
                if let Some(id) = identity {
                    if id.file_id == [0; 16] {
                        return Err(bad_shape());
                    }
                    // Multiplicity above one is all that matters. Count only
                    // within this observation; the other side is independent.
                    let count = physical.entry(*id).or_default();
                    *count = count.saturating_add(1).min(2);
                }
            }
            ObjectLocation::RegistryKey { hive, key, .. }
                if registry_origin(&row.origin)
                    && matches!(hive, RegistryHive::User(_))
                    && row.metadata.kind == EvidenceObjectKind::RegistryKey =>
            {
                add_units(&mut units, key)?;
            }
            ObjectLocation::RegistryValue {
                hive,
                key,
                value,
                value_type,
                ..
            } if registry_origin(&row.origin)
                && matches!(hive, RegistryHive::User(_))
                && row.metadata.kind == EvidenceObjectKind::RegistryValue
                && row.metadata.registry_type == Some(*value_type) =>
            {
                add_units(&mut units, key)?;
                if let RegistryValueName::Named(name) = value {
                    add_units(&mut units, name)?;
                }
            }
            _ => return Err(bad_shape()),
        }
    }
    Ok(physical)
}
fn origin_rank(origin: &SnapshotCapturedOrigin) -> (u8, u8) {
    match origin {
        SnapshotCapturedOrigin::File(origin) => (0, *origin as u8),
        SnapshotCapturedOrigin::Registry(origin) => (1, *origin as u8),
    }
}
struct RegistryParts<'a> {
    hive: &'a RegistryHive,
    view: RegistryView,
    key: &'a WindowsText,
    value: Option<&'a RegistryValueName>,
}
fn registry_parts(location: &ObjectLocation) -> Option<RegistryParts<'_>> {
    match location {
        ObjectLocation::RegistryKey { hive, view, key } => Some(RegistryParts {
            hive,
            view: *view,
            key,
            value: None,
        }),
        ObjectLocation::RegistryValue {
            hive,
            view,
            key,
            value,
            ..
        } => Some(RegistryParts {
            hive,
            view: *view,
            key,
            value: Some(value),
        }),
        _ => None,
    }
}
fn hive_order(a: &RegistryHive, b: &RegistryHive) -> Ordering {
    match (a, b) {
        (RegistryHive::Machine, RegistryHive::Machine) => Ordering::Equal,
        (RegistryHive::Machine, _) => Ordering::Less,
        (_, RegistryHive::Machine) => Ordering::Greater,
        (RegistryHive::User(a), RegistryHive::User(b)) => a.as_str().cmp(b.as_str()),
    }
}
fn view_rank(value: RegistryView) -> u8 {
    match value {
        RegistryView::View32 => 0,
        RegistryView::View64 => 1,
        RegistryView::Shared => 2,
    }
}
fn value_rank(value: Option<&RegistryValueName>) -> u8 {
    match value {
        None => 0, // actual key row, not its default value
        Some(RegistryValueName::Default) => 1,
        Some(RegistryValueName::Named(_)) => 2,
    }
}
fn ordinal(
    a: &WindowsText,
    b: &WindowsText,
    budget: &Budget<'_>,
) -> Result<Ordering, StorageError> {
    budget.check()?;
    let result = rustyclear_windows::discovery::registry_key_order(a, b)
        .map_err(|_| StorageError::Conflict("snapshot ordinal comparison"))?;
    budget.check()?;
    Ok(result)
}
fn logical_key(
    a: &SnapshotRowWitness,
    b: &SnapshotRowWitness,
    budget: &Budget<'_>,
) -> Result<Ordering, StorageError> {
    budget.check()?;
    let order = origin_rank(&a.origin).cmp(&origin_rank(&b.origin));
    if order != Ordering::Equal {
        return Ok(order);
    }
    if let (ObjectLocation::File { path: a, .. }, ObjectLocation::File { path: b, .. }) =
        (&a.location, &b.location)
    {
        // Exact recorded UTF-16, no case fold, alias, verbatim-prefix
        // removal, filesystem resolution or physical identity in this key.
        return Ok(a.as_wide().cmp(b.as_wide()));
    }
    let a = registry_parts(&a.location).ok_or_else(bad_shape)?;
    let b = registry_parts(&b.location).ok_or_else(bad_shape)?;
    let order = hive_order(a.hive, b.hive).then_with(|| view_rank(a.view).cmp(&view_rank(b.view)));
    if order != Ordering::Equal {
        return Ok(order);
    }
    let order = ordinal(a.key, b.key, budget)?;
    if order != Ordering::Equal {
        return Ok(order);
    }
    let order = value_rank(a.value).cmp(&value_rank(b.value));
    if order != Ordering::Equal {
        return Ok(order);
    }
    match (a.value, b.value) {
        (Some(RegistryValueName::Named(a)), Some(RegistryValueName::Named(b))) => {
            ordinal(a, b, budget)
        }
        _ => Ok(Ordering::Equal),
    }
}

/// Fallible stable bottom-up merge sort; only references are copied. Do not
/// use a fallible comparator with std sorting and an inconsistent fallback:
/// an ordinal error or cancellation discards the entire comparison.
fn sort_rows(items: &mut Vec<Item<'_>>, budget: &Budget<'_>) -> Result<(), StorageError> {
    let count = items.len();
    let mut scratch = items.clone();
    let mut width = 1;
    while width < count {
        budget.check()?;
        let mut start = 0;
        while start < count {
            let middle = (start + width).min(count);
            let end = (middle + width).min(count);
            let (mut left, mut right) = (start, middle);
            for dest in &mut scratch[start..end] {
                budget.check()?;
                if left < middle
                    && (right == end
                        || logical_key(items[left].row, items[right].row, budget)?
                            != Ordering::Greater)
                {
                    *dest = items[left];
                    left += 1;
                } else {
                    *dest = items[right];
                    right += 1;
                }
            }
            start = end;
        }
        std::mem::swap(items, &mut scratch);
        width *= 2;
    }
    Ok(())
}

fn label(text: &WindowsText) -> Option<String> {
    if text.as_wide().len() > MAX_LABEL_UNITS {
        return None;
    }
    let value = String::from_utf16(text.as_wide()).ok()?;
    // Use the same closed display filter as independent report validation.
    snapshot_label_safe(&value).then_some(value)
}
fn recorded(row: &SnapshotRowWitness) -> Result<SnapshotRecordedRow, StorageError> {
    let label = match &row.location {
        ObjectLocation::File { path, .. } => SnapshotLocationLabel::File {
            path: snapshot_literal_file_path_valid(path)
                .then(|| label(path))
                .flatten(),
        },
        ObjectLocation::RegistryKey { view, key, .. } => SnapshotLocationLabel::RegistryKey {
            view: *view,
            key: label(key),
        },
        ObjectLocation::RegistryValue {
            view, key, value, ..
        } => SnapshotLocationLabel::RegistryValue {
            view: *view,
            key: label(key),
            value: match value {
                RegistryValueName::Default => SnapshotValueLabel::Default,
                RegistryValueName::Named(name) => SnapshotValueLabel::Named(label(name)),
            },
        },
        _ => return Err(bad_shape()),
    };
    Ok(SnapshotRecordedRow {
        ordinal: row.ordinal,
        object_id: row.object_id,
        origin: row.origin,
        label,
        metadata: row.metadata,
    })
}
fn single(item: Item<'_>, disposition: D) -> Result<SnapshotDiffEntry, StorageError> {
    let value = recorded(item.row)?;
    let (a, b) = match item.side {
        Side::A => (Some(value), None),
        Side::B => (None, Some(value)),
    };
    Ok(SnapshotDiffEntry { a, b, disposition })
}
fn file_identity(row: &SnapshotRowWitness) -> Option<FileIdentity> {
    match &row.location {
        ObjectLocation::File { identity, .. } => *identity,
        _ => None,
    }
}
fn duplicate_physical(
    item: Item<'_>,
    a: &HashMap<FileIdentity, u8>,
    b: &HashMap<FileIdentity, u8>,
) -> bool {
    // Multiplicity on either side makes the physical group ambiguous even
    // for a different spelling on the opposite side. A unique ID observed
    // at two different paths is still not a rename inference.
    // Missing identity is not proof of the same physical object.
    file_identity(item.row).is_none_or(|id| {
        [a, b]
            .into_iter()
            .any(|counts| counts.get(&id).is_some_and(|&n| n > 1))
    })
}
fn root_reason(comparability: SnapshotFileComparability) -> Result<Option<R>, StorageError> {
    match comparability {
        SnapshotFileComparability::SameRecordedRoot => Ok(None),
        SnapshotFileComparability::NoOrdinaryRows => Err(bad_shape()),
        SnapshotFileComparability::RootUnavailable => Ok(Some(R::RootUnavailable)),
        SnapshotFileComparability::RootDifferent => Ok(Some(R::RootDifferent)),
        SnapshotFileComparability::OriginDifferent => Ok(Some(R::OriginDifferent)),
    }
}
fn group_reason(
    group: &[Item<'_>],
    comparability: SnapshotFileComparability,
    a: &HashMap<FileIdentity, u8>,
    b: &HashMap<FileIdentity, u8>,
    budget: &Budget<'_>,
) -> Result<Option<R>, StorageError> {
    let first = group.first().ok_or_else(bad_shape)?.row;
    let file = if let ObjectLocation::File { path, .. } = &first.location {
        if let Some(reason) = root_reason(comparability)? {
            return Ok(Some(reason));
        }
        if !snapshot_literal_file_path_valid(path) {
            return Ok(Some(R::InvalidLiteralPath));
        }
        true
    } else {
        false
    };
    let (mut a_count, mut b_count) = (0, 0);
    let mut duplicate = false;
    for item in group {
        budget.check()?;
        match item.side {
            Side::A => a_count += 1,
            Side::B => b_count += 1,
        }
        if file && duplicate_physical(*item, a, b) {
            duplicate = true;
        }
    }
    if a_count > 1 || b_count > 1 {
        Ok(Some(R::AmbiguousLogicalKey))
    } else if duplicate {
        Ok(Some(R::AmbiguousPhysicalIdentity))
    } else {
        Ok(None)
    }
}
fn append_group(
    entries: &mut Vec<SnapshotDiffEntry>,
    group: &[Item<'_>],
    reason: Option<R>,
    budget: &Budget<'_>,
) -> Result<(), StorageError> {
    if let Some(reason) = reason {
        // All members, including matching counterpart observations, are
        // individually shown ambiguous. Never first-wins or arbitrary pairs.
        for item in group {
            budget.check()?;
            entries.push(single(*item, D::NotComparable(reason))?);
        }
        return Ok(());
    }
    match group {
        [item] => entries.push(single(
            *item,
            match item.side {
                Side::A => D::OnlyObservedA,
                Side::B => D::OnlyObservedB,
            },
        )?),
        [first, second] if first.side != second.side => {
            let (a, b) = if first.side == Side::A {
                (first.row, second.row)
            } else {
                (second.row, first.row)
            };
            let disposition = if matches!(&a.location, ObjectLocation::File { .. })
                && file_identity(a) != file_identity(b)
            {
                D::DifferentPhysicalIdentityAtRecordedPath
            } else if a.metadata == b.metadata {
                // Equality of *recorded fields*, including explicit unknowns;
                // never equality of bytes, content, access, or current state.
                D::SameRecordedMetadata
            } else {
                D::RecordedMetadataDifferent
            };
            entries.push(SnapshotDiffEntry {
                a: Some(recorded(a)?),
                b: Some(recorded(b)?),
                disposition,
            });
        }
        _ => return Err(bad_shape()),
    }
    Ok(())
}

/// Each input row is represented exactly once; only-observed does not mean
/// created/deleted, absence, rename, ownership, or a proposed operation.
pub(super) fn match_rows(
    a: &[SnapshotRowWitness],
    b: &[SnapshotRowWitness],
    file_comparability: SnapshotFileComparability,
    deadline: Instant,
    cancel: &AtomicBool,
) -> Result<Vec<SnapshotDiffEntry>, StorageError> {
    let local = Instant::now()
        .checked_add(MAX_WORK)
        .ok_or(StorageError::SnapshotLimit)?;
    let budget = Budget {
        deadline: deadline.min(local),
        cancel,
    };
    budget.check()?;
    let a_physical = inspect_side(a, &budget)?;
    let b_physical = inspect_side(b, &budget)?;
    let mut items: Vec<_> = a
        .iter()
        .map(|row| Item { side: Side::A, row })
        .chain(b.iter().map(|row| Item { side: Side::B, row }))
        .collect();
    sort_rows(&mut items, &budget)?;
    let mut entries = Vec::with_capacity(items.len());
    let mut start = 0;
    while start < items.len() {
        budget.check()?;
        let mut end = start + 1;
        while end < items.len()
            && logical_key(items[start].row, items[end].row, &budget)? == Ordering::Equal
        {
            end += 1;
        }
        let group = &items[start..end];
        let reason = group_reason(group, file_comparability, &a_physical, &b_physical, &budget)?;
        append_group(&mut entries, group, reason, &budget)?;
        start = end;
    }
    budget.check()?;
    Ok(entries)
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use rustyclear_domain::{
        EvidenceValueRead, ObjectId, SnapshotOwnerMetadata, SnapshotRecordedMeta, UserSid,
    };

    fn text(value: &str) -> WindowsText {
        WindowsText::new(value.encode_utf16().collect()).expect("synthetic recorded text")
    }
    fn file(ordinal: u32, leaf: &str, physical: u8, size: u64) -> SnapshotRowWitness {
        SnapshotRowWitness {
            ordinal,
            object_id: ObjectId::new(),
            location: ObjectLocation::File {
                path: text(&format!(r"C:\Fixture\{leaf}")),
                identity: Some(FileIdentity {
                    volume_serial: 1,
                    file_id: [physical; 16],
                }),
                owner_sid: None,
            },
            origin: SnapshotCapturedOrigin::File(EvidenceFileOrigin::StandardInstallRoot),
            metadata: SnapshotRecordedMeta {
                kind: EvidenceObjectKind::File,
                logical_bytes: Some(size),
                allocated_bytes: None,
                link_count: Some(1),
                registry_type: None,
                owner: SnapshotOwnerMetadata::Unknown,
                value_read: None,
            },
        }
    }
    fn registry(
        ordinal: u32,
        key: &str,
        value: Option<RegistryValueName>,
        size: u64,
    ) -> SnapshotRowWitness {
        let hive =
            RegistryHive::User(UserSid::new("S-1-5-21-1-2-3-1001".into()).expect("fixture SID"));
        let kind = if value.is_some() {
            EvidenceObjectKind::RegistryValue
        } else {
            EvidenceObjectKind::RegistryKey
        };
        let location = if let Some(value) = value {
            ObjectLocation::RegistryValue {
                hive,
                view: RegistryView::Shared,
                key: text(key),
                value,
                value_type: 4,
            }
        } else {
            ObjectLocation::RegistryKey {
                hive,
                view: RegistryView::Shared,
                key: text(key),
            }
        };
        SnapshotRowWitness {
            ordinal,
            object_id: ObjectId::new(),
            origin: SnapshotCapturedOrigin::Registry(EvidenceOrigin::ExactRegistration),
            location,
            metadata: SnapshotRecordedMeta {
                kind,
                logical_bytes: (kind == EvidenceObjectKind::RegistryValue).then_some(size),
                allocated_bytes: None,
                link_count: None,
                registry_type: (kind == EvidenceObjectKind::RegistryValue).then_some(4),
                owner: SnapshotOwnerMetadata::NotApplicable,
                value_read: (kind == EvidenceObjectKind::RegistryValue)
                    .then_some(EvidenceValueRead::MetadataOnly),
            },
        }
    }
    #[test]
    fn stored_metadata_groups_preserve_ambiguity_and_literal_identity() {
        let mut a = vec![
            file(0, "replace.exe", 1, 10),
            file(1, "same.exe", 3, 10),
            file(2, "meta.exe", 4, 10),
            file(3, "old.exe", 5, 10),
            file(4, "duplicate-a.exe", 6, 10),
            file(5, "duplicate-b.exe", 6, 10),
            file(6, "logical-duplicate.exe", 9, 10),
            file(7, "logical-duplicate.exe", 10, 10),
            file(8, r"..\bad.exe", 12, 10),
            file(9, "Case.exe", 13, 10),
            registry(10, r"Software\Fixture", None, 0),
            registry(11, r"Software\Fixture", Some(RegistryValueName::Default), 4),
            registry(
                12,
                r"Software\Fixture",
                Some(RegistryValueName::Named(text("Default"))),
                4,
            ),
        ];
        let b = vec![
            file(0, "replace.exe", 2, 10),
            file(1, "same.exe", 3, 10),
            file(2, "meta.exe", 4, 20),
            file(3, "new.exe", 5, 10),
            file(4, "duplicate-a.exe", 7, 10),
            file(5, "duplicate-b.exe", 8, 10),
            file(6, "logical-duplicate.exe", 11, 10),
            file(7, "case.exe", 13, 10),
            file(11, "duplicate-other-spelling.exe", 6, 10),
            registry(8, r"software\fixture", None, 0),
            registry(9, r"software\fixture", Some(RegistryValueName::Default), 8),
            registry(
                10,
                r"software\fixture",
                Some(RegistryValueName::Named(text("default"))),
                4,
            ),
        ];
        let cancel = AtomicBool::new(false);
        let deadline = Instant::now() + Duration::from_secs(10);
        let entries = match_rows(
            &a,
            &b,
            SnapshotFileComparability::SameRecordedRoot,
            deadline,
            &cancel,
        )
        .expect("historical synthetic comparison");
        let count = |disposition| {
            entries
                .iter()
                .filter(|e| e.disposition == disposition)
                .count()
        };
        assert_eq!(count(D::DifferentPhysicalIdentityAtRecordedPath), 1);
        assert_eq!(count(D::SameRecordedMetadata), 3);
        assert_eq!(count(D::RecordedMetadataDifferent), 2);
        assert_eq!(count(D::OnlyObservedA), 2);
        assert_eq!(count(D::OnlyObservedB), 2);
        assert_eq!(count(D::NotComparable(R::AmbiguousPhysicalIdentity)), 5);
        assert_eq!(count(D::NotComparable(R::AmbiguousLogicalKey)), 3);
        assert_eq!(count(D::NotComparable(R::InvalidLiteralPath)), 1);
        assert_eq!(entries.iter().filter(|e| e.a.is_some()).count(), a.len());
        assert_eq!(entries.iter().filter(|e| e.b.is_some()).count(), b.len());
        assert!(label(&text("S-1-5-21-1")).is_none());
        assert!(label(&WindowsText::new(vec![0xd800]).expect("unpaired fixture")).is_none());
        let roots_differ = match_rows(
            &a,
            &b,
            SnapshotFileComparability::RootDifferent,
            deadline,
            &cancel,
        )
        .expect("registry remains comparable");
        assert_eq!(
            roots_differ
                .iter()
                .filter(|e| e.disposition == D::NotComparable(R::RootDifferent))
                .count(),
            19
        );
        cancel.store(true, AtomicOrdering::Release);
        assert!(matches!(
            match_rows(
                &a,
                &b,
                SnapshotFileComparability::SameRecordedRoot,
                deadline,
                &cancel
            ),
            Err(StorageError::SnapshotCancelled)
        ));
        cancel.store(false, AtomicOrdering::Release);
        a.push(file(0, "duplicate-index.exe", 14, 10));
        assert!(matches!(
            match_rows(
                &a,
                &b,
                SnapshotFileComparability::SameRecordedRoot,
                deadline,
                &cancel
            ),
            Err(StorageError::CorruptDatabase)
        ));
    }
}
