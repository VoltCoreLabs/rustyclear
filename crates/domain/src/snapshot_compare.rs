//! Historical read-only snapshot projection. No content hash, raw owner SID,
//! physical FileID or execution authority is exposed by the report.
use crate::{
    DomainError, EvidenceFileOrigin, EvidenceObjectKind, EvidenceOrigin, EvidenceValueRead,
    MAX_EVIDENCE_OBJECTS, ObjectId, RegistryView, WindowsText, evidence_msi_service::exact_dos,
};
use std::collections::HashSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotObservedPrimary {
    Arp,
    Msi,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotIncompatibility {
    SameSnapshot,
    PrimaryChanged,
    ScopeModeChanged,
    LegacyProvenance,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SnapshotCapturedOrigin {
    File(EvidenceFileOrigin),
    Registry(EvidenceOrigin),
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotFileComparability {
    SameRecordedRoot,
    NoOrdinaryRows,
    RootUnavailable,
    RootDifferent,
    OriginDifferent,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotOwnerMetadata {
    KnownCurrentUser,
    Unknown,
    NotApplicable,
}
/// Only previously recorded metadata, not content or current existence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotRecordedMeta {
    pub kind: EvidenceObjectKind,
    pub logical_bytes: Option<u64>,
    pub allocated_bytes: Option<u64>,
    pub link_count: Option<u32>,
    pub registry_type: Option<u32>,
    pub owner: SnapshotOwnerMetadata,
    pub value_read: Option<EvidenceValueRead>,
}
#[derive(Clone, PartialEq, Eq)]
pub enum SnapshotValueLabel {
    Default,
    Named(Option<String>),
}
#[derive(Clone, PartialEq, Eq)]
pub enum SnapshotLocationLabel {
    File {
        path: Option<String>,
    },
    RegistryKey {
        view: RegistryView,
        key: Option<String>,
    },
    RegistryValue {
        view: RegistryView,
        key: Option<String>,
        value: SnapshotValueLabel,
    },
}
/// A strict lexical gate on saved text only; it does not open a path.
pub fn snapshot_literal_file_path_valid(path: &WindowsText) -> bool {
    exact_dos(path).is_some()
}
/// Suppress instead of lossily replacing/truncating invalid or sensitive text.
pub fn snapshot_label_safe(value: &str) -> bool {
    !value.is_empty() && value.encode_utf16().count() <= 4096
        && !value.as_bytes().windows(4).any(|units| units.eq_ignore_ascii_case(b"S-1-"))
        && value.chars().all(|c| !c.is_control() && !matches!(c, '\u{061c}'|'\u{200e}'|'\u{200f}'|'\u{2028}'..='\u{202e}'|'\u{2066}'..='\u{2069}'))
}
fn label_valid(label: &Option<String>) -> bool {
    label.as_deref().is_none_or(snapshot_label_safe)
}
#[derive(Clone, PartialEq, Eq)]
pub struct SnapshotRecordedRow {
    pub ordinal: u32,
    pub object_id: ObjectId,
    pub origin: SnapshotCapturedOrigin,
    pub label: SnapshotLocationLabel,
    pub metadata: SnapshotRecordedMeta,
}
impl SnapshotRecordedRow {
    fn validate(&self) -> bool {
        use EvidenceObjectKind as K;
        use SnapshotCapturedOrigin as O;
        use SnapshotLocationLabel as L;
        use SnapshotOwnerMetadata as Owner;
        let m = &self.metadata;
        match (self.origin, m.kind, &self.label) {
            (
                O::File(
                    EvidenceFileOrigin::StandardInstallRoot
                    | EvidenceFileOrigin::SelectedLocalLowRoot,
                ),
                K::File | K::Directory,
                L::File { path },
            ) => {
                label_valid(path)
                    && m.owner != Owner::NotApplicable
                    && m.link_count.is_some_and(|links| links > 0)
                    && m.registry_type.is_none()
                    && m.value_read.is_none()
                    && match m.kind {
                        K::File => m.logical_bytes.is_some(),
                        K::Directory => m.logical_bytes.is_none() && m.allocated_bytes.is_none(),
                        _ => false,
                    }
            }
            (
                O::Registry(EvidenceOrigin::ExactRegistration | EvidenceOrigin::AppPaths),
                K::RegistryKey,
                L::RegistryKey { key, .. },
            ) => {
                label_valid(key)
                    && m.owner == Owner::NotApplicable
                    && m.link_count.is_none()
                    && m.logical_bytes.is_none()
                    && m.allocated_bytes.is_none()
                    && m.registry_type.is_none()
                    && m.value_read.is_none()
            }
            (
                O::Registry(EvidenceOrigin::ExactRegistration | EvidenceOrigin::AppPaths),
                K::RegistryValue,
                L::RegistryValue { key, value, .. },
            ) => {
                label_valid(key)
                    && match value {
                        SnapshotValueLabel::Default => true,
                        SnapshotValueLabel::Named(name) => label_valid(name),
                    }
                    && m.owner == Owner::NotApplicable
                    && m.link_count.is_none()
                    && m.logical_bytes.is_some()
                    && m.allocated_bytes.is_none()
                    && m.registry_type.is_some()
                    && m.value_read.is_some()
            }
            _ => false,
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotIncomparableReason {
    RootUnavailable,
    RootDifferent,
    OriginDifferent,
    AmbiguousLogicalKey,
    AmbiguousPhysicalIdentity,
    InvalidLiteralPath,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotDiffDisposition {
    SameRecordedMetadata,
    RecordedMetadataDifferent,
    DifferentPhysicalIdentityAtRecordedPath,
    OnlyObservedA,
    OnlyObservedB,
    NotComparable(SnapshotIncomparableReason),
}
#[derive(Clone, PartialEq, Eq)]
pub struct SnapshotDiffEntry {
    pub a: Option<SnapshotRecordedRow>,
    pub b: Option<SnapshotRecordedRow>,
    pub disposition: SnapshotDiffDisposition,
}
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotDiffCounts {
    pub same_recorded_metadata: u32,
    pub different_recorded_metadata: u32,
    pub different_physical_identity: u32,
    pub only_a: u32,
    pub only_b: u32,
    pub not_comparable_a: u32,
    pub not_comparable_b: u32,
    pub excluded_shortcut_a: u32,
    pub excluded_shortcut_b: u32,
    pub excluded_unsupported_a: u32,
    pub excluded_unsupported_b: u32,
}
impl SnapshotDiffCounts {
    /// Reconcile actual row references once per side, including actual exclusions.
    pub fn from_entries(
        entries: &[SnapshotDiffEntry],
        a_rows: u32,
        b_rows: u32,
        exclusions: Self,
    ) -> Result<Self, DomainError> {
        use SnapshotDiffDisposition as D;
        if a_rows as usize > MAX_EVIDENCE_OBJECTS
            || b_rows as usize > MAX_EVIDENCE_OBJECTS
            || entries.len() > MAX_EVIDENCE_OBJECTS * 2
        {
            return Err(DomainError::InvalidMetadata);
        }
        let mut counts = Self {
            excluded_shortcut_a: exclusions.excluded_shortcut_a,
            excluded_shortcut_b: exclusions.excluded_shortcut_b,
            excluded_unsupported_a: exclusions.excluded_unsupported_a,
            excluded_unsupported_b: exclusions.excluded_unsupported_b,
            ..Self::default()
        };
        let mut a_ids = HashSet::new();
        let mut b_ids = HashSet::new();
        let mut a_ordinals = HashSet::new();
        let mut b_ordinals = HashSet::new();
        for entry in entries {
            if let Some(row) = &entry.a
                && (!row.validate()
                    || row.ordinal >= a_rows
                    || !a_ids.insert(row.object_id)
                    || !a_ordinals.insert(row.ordinal))
            {
                return Err(DomainError::InvalidMetadata);
            }
            if let Some(row) = &entry.b
                && (!row.validate()
                    || row.ordinal >= b_rows
                    || !b_ids.insert(row.object_id)
                    || !b_ordinals.insert(row.ordinal))
            {
                return Err(DomainError::InvalidMetadata);
            }
            match (entry.disposition, &entry.a, &entry.b) {
                (D::SameRecordedMetadata, Some(a), Some(b))
                    if a.origin == b.origin && a.metadata == b.metadata =>
                {
                    counts.same_recorded_metadata += 1
                }
                (D::RecordedMetadataDifferent, Some(a), Some(b))
                    if a.origin == b.origin && a.metadata != b.metadata =>
                {
                    counts.different_recorded_metadata += 1
                }
                (D::DifferentPhysicalIdentityAtRecordedPath, Some(a), Some(b))
                    if a.origin == b.origin
                        && matches!(a.origin, SnapshotCapturedOrigin::File(_)) =>
                {
                    counts.different_physical_identity += 1
                }
                (D::OnlyObservedA, Some(_), None) => counts.only_a += 1,
                (D::OnlyObservedB, None, Some(_)) => counts.only_b += 1,
                (D::NotComparable(_), Some(_), None) => counts.not_comparable_a += 1,
                (D::NotComparable(_), None, Some(_)) => counts.not_comparable_b += 1,
                _ => return Err(DomainError::InvalidMetadata),
            }
        }
        if a_ids.len() as u64
            + u64::from(counts.excluded_shortcut_a)
            + u64::from(counts.excluded_unsupported_a)
            != u64::from(a_rows)
            || b_ids.len() as u64
                + u64::from(counts.excluded_shortcut_b)
                + u64::from(counts.excluded_unsupported_b)
                != u64::from(b_rows)
        {
            return Err(DomainError::InvalidMetadata);
        }
        Ok(counts)
    }
}
