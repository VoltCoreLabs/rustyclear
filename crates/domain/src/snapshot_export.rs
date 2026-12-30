//! Closed, redacted, write-only format v1 for one actual historical A/B report.
//! No application/physical/object identifiers, paths, names, raw values,
//! digests, free text, executable input, or import/deserialization route.
use crate::{
    DomainError, EvidenceCoverage, EvidenceCoverageStatus, EvidenceFileOrigin,
    EvidenceFileOriginCoverage, EvidenceFileScope, EvidenceObjectKind, EvidenceOrigin,
    EvidenceOriginCoverage, EvidenceScanMode, EvidenceValueRead, MAX_EVIDENCE_OBJECTS,
    SnapshotCapturedOrigin, SnapshotDiffCounts, SnapshotDiffDisposition, SnapshotDiffEntry,
    SnapshotFileComparability, SnapshotIncomparableReason, SnapshotObservedPrimary,
    SnapshotOwnerMetadata, SnapshotRecordedMeta, SnapshotRecordedRow, TimestampMs,
    validate_file_origin_rollup,
};
use serde::{Serialize, Serializer};
use std::{
    collections::HashSet,
    io::{self, Write},
};

pub const MAX_SNAPSHOT_EXPORT_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_SNAPSHOT_EXPORT_ROWS: usize = MAX_EVIDENCE_OBJECTS * 2;

mod formats;

/// Explicit output encoding, never inferred from an arbitrary filename.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotExportFormat {
    Json,
    Csv,
    Html,
}
impl SnapshotExportFormat {
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Csv => "csv",
            Self::Html => "html",
        }
    }
    pub const fn label(self) -> &'static str {
        match self {
            Self::Json => "JSON",
            Self::Csv => "CSV",
            Self::Html => "HTML",
        }
    }
}
/// Pure exact display and suffix guard; physical scope is independently
/// requalified by the native writer. No alias, path transformation or probe.
pub fn snapshot_export_destination_label(
    path: &crate::WindowsText,
    format: SnapshotExportFormat,
) -> Option<String> {
    let raw = path.as_wide();
    if !(4..=259).contains(&raw.len())
        || !matches!(raw[0], 65..=90 | 97..=122)
        || raw[1..3] != [58, 92]
        || !crate::snapshot_literal_file_path_valid(path)
    {
        return None;
    }
    let display = String::from_utf16(raw).ok()?;
    if !crate::snapshot_label_safe(&display) {
        return None;
    }
    let leaf = display.rsplit('\\').next()?;
    let (stem, suffix) = leaf.rsplit_once('.')?;
    (!stem.is_empty() && suffix.eq_ignore_ascii_case(format.extension())).then_some(display)
}

// Deliberate, report-local wire enums. The existing F11 DTOs (including labels
// and identifiers) never acquire a generic serialization implementation.
macro_rules! export_enum {
    ($wire:ident, $source:ident, $($variant:ident),+ $(,)?) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
        #[serde(rename_all = "snake_case")]
        pub enum $wire { $($variant),+ }
        impl From<$source> for $wire {
            fn from(value: $source) -> Self {
                match value { $($source::$variant => Self::$variant),+ }
            }
        }
        impl From<$wire> for $source {
            fn from(value: $wire) -> Self {
                match value { $($wire::$variant => Self::$variant),+ }
            }
        }
    };
}
export_enum!(SnapshotExportPrimary, SnapshotObservedPrimary, Arp, Msi);
export_enum!(
    SnapshotExportFileComparability,
    SnapshotFileComparability,
    SameRecordedRoot,
    NoOrdinaryRows,
    RootUnavailable,
    RootDifferent,
    OriginDifferent
);
export_enum!(
    SnapshotExportOwner,
    SnapshotOwnerMetadata,
    KnownCurrentUser,
    Unknown,
    NotApplicable
);
export_enum!(
    SnapshotExportIncomparableReason,
    SnapshotIncomparableReason,
    RootUnavailable,
    RootDifferent,
    OriginDifferent,
    AmbiguousLogicalKey,
    AmbiguousPhysicalIdentity,
    InvalidLiteralPath
);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum ReportKind {
    SnapshotComparison,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum ReportScope {
    HistoricalOwnUser,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum NotProofOf {
    CurrentExistence,
    ContentEquality,
    Creation,
    Deletion,
    Replacement,
    Rename,
    Ownership,
    ReclaimableSpace,
    ActionAuthority,
}
const LIMITATIONS: [NotProofOf; 9] = [
    NotProofOf::CurrentExistence,
    NotProofOf::ContentEquality,
    NotProofOf::Creation,
    NotProofOf::Deletion,
    NotProofOf::Replacement,
    NotProofOf::Rename,
    NotProofOf::Ownership,
    NotProofOf::ReclaimableSpace,
    NotProofOf::ActionAuthority,
];

#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct SnapshotExportSide {
    pub observed_at: TimestampMs,
    pub started_at: TimestampMs,
    pub finished_at: TimestampMs,
    pub row_count: u32,
    pub primary: SnapshotExportPrimary,
    pub mode: EvidenceScanMode,
    pub file_scope: EvidenceFileScope,
    pub sources: Vec<EvidenceCoverage>,
    pub origins: Vec<EvidenceOriginCoverage>,
    pub file_origins: Vec<EvidenceFileOriginCoverage>,
}
impl SnapshotExportSide {
    fn validate(&self) -> Result<(), DomainError> {
        if self.started_at > self.finished_at
            || self.row_count as usize > MAX_EVIDENCE_OBJECTS
            || self.sources.len() != 2
            || self.sources[0].source == self.sources[1].source
            || self.origins.len() != self.mode.origins().len()
            || self
                .origins
                .iter()
                .zip(self.mode.origins())
                .any(|(actual, expected)| {
                    actual.origin != *expected
                        || actual.validate().is_err()
                        || actual.status == EvidenceCoverageStatus::Cancelled
                })
        {
            return Err(DomainError::InvalidMetadata);
        }
        let mut emitted = 0u64;
        for entry in &self.sources {
            entry.validate()?;
            if entry.status == EvidenceCoverageStatus::Cancelled {
                return Err(DomainError::InvalidMetadata);
            }
            entry.validate_origin_rollup(&self.origins)?;
            emitted += u64::from(entry.emitted);
        }
        if emitted != u64::from(self.row_count) {
            return Err(DomainError::InvalidMetadata);
        }
        let broad = self
            .origins
            .iter()
            .find(|row| row.origin == EvidenceOrigin::InstallTree)
            .ok_or(DomainError::InvalidMetadata)?;
        validate_file_origin_rollup(self.file_scope, &self.file_origins, broad)
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum ExportOrigin {
    File(EvidenceFileOrigin),
    Registry(EvidenceOrigin),
}
impl From<SnapshotCapturedOrigin> for ExportOrigin {
    fn from(value: SnapshotCapturedOrigin) -> Self {
        match value {
            SnapshotCapturedOrigin::File(origin) => Self::File(origin),
            SnapshotCapturedOrigin::Registry(origin) => Self::Registry(origin),
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum ExportDisposition {
    SameRecordedMetadata,
    RecordedMetadataDifferent,
    DifferentPhysicalIdentityAtRecordedPath,
    OnlyObservedA,
    OnlyObservedB,
    NotComparable(SnapshotExportIncomparableReason),
}
impl From<SnapshotDiffDisposition> for ExportDisposition {
    fn from(value: SnapshotDiffDisposition) -> Self {
        use SnapshotDiffDisposition as D;
        match value {
            D::SameRecordedMetadata => Self::SameRecordedMetadata,
            D::RecordedMetadataDifferent => Self::RecordedMetadataDifferent,
            D::DifferentPhysicalIdentityAtRecordedPath => {
                Self::DifferentPhysicalIdentityAtRecordedPath
            }
            D::OnlyObservedA => Self::OnlyObservedA,
            D::OnlyObservedB => Self::OnlyObservedB,
            D::NotComparable(reason) => Self::NotComparable(reason.into()),
        }
    }
}
// u64 sizes are decimal strings, so even readers using IEEE-754 JSON numbers
// preserve exact byte counts. Missing observations serialize explicitly null.
fn decimal_size<S: Serializer>(value: &Option<u64>, serializer: S) -> Result<S::Ok, S::Error> {
    match value {
        Some(bytes) => serializer.serialize_some(&bytes.to_string()),
        None => serializer.serialize_none(),
    }
}
#[derive(Clone, PartialEq, Eq, Serialize)]
struct ExportRow {
    /// Original within-side recorded position only, never a persistent ID.
    recorded_ordinal: u32,
    origin: ExportOrigin,
    kind: EvidenceObjectKind,
    #[serde(serialize_with = "decimal_size")]
    logical_bytes: Option<u64>,
    #[serde(serialize_with = "decimal_size")]
    allocated_bytes: Option<u64>,
    link_count: Option<u32>,
    registry_type: Option<u32>,
    owner: SnapshotExportOwner,
    value_read: Option<EvidenceValueRead>,
}
impl From<&SnapshotRecordedRow> for ExportRow {
    fn from(row: &SnapshotRecordedRow) -> Self {
        let meta = row.metadata;
        Self {
            recorded_ordinal: row.ordinal,
            origin: row.origin.into(),
            kind: meta.kind,
            logical_bytes: meta.logical_bytes,
            allocated_bytes: meta.allocated_bytes,
            link_count: meta.link_count,
            registry_type: meta.registry_type,
            owner: meta.owner.into(),
            value_read: meta.value_read,
        }
    }
}
impl ExportRow {
    fn metadata(&self) -> SnapshotRecordedMeta {
        SnapshotRecordedMeta {
            kind: self.kind,
            logical_bytes: self.logical_bytes,
            allocated_bytes: self.allocated_bytes,
            link_count: self.link_count,
            registry_type: self.registry_type,
            owner: self.owner.into(),
            value_read: self.value_read,
        }
    }
    fn validate(&self, side: &SnapshotExportSide) -> bool {
        use EvidenceObjectKind as K;
        use SnapshotExportOwner as O;
        self.recorded_ordinal < side.row_count
            && match (self.origin, self.kind) {
                (
                    ExportOrigin::File(
                        origin @ (EvidenceFileOrigin::StandardInstallRoot
                        | EvidenceFileOrigin::SelectedLocalLowRoot),
                    ),
                    K::File | K::Directory,
                ) => {
                    side.file_scope.origins().contains(&origin)
                        && self.owner != O::NotApplicable
                        && self.link_count.is_some_and(|links| links > 0)
                        && self.registry_type.is_none()
                        && self.value_read.is_none()
                        && match self.kind {
                            K::File => self.logical_bytes.is_some(),
                            K::Directory => {
                                self.logical_bytes.is_none() && self.allocated_bytes.is_none()
                            }
                            _ => false,
                        }
                }
                (
                    ExportOrigin::Registry(
                        origin @ (EvidenceOrigin::ExactRegistration | EvidenceOrigin::AppPaths),
                    ),
                    K::RegistryKey,
                ) => {
                    side.mode.origins().contains(&origin)
                        && self.owner == O::NotApplicable
                        && self.link_count.is_none()
                        && self.logical_bytes.is_none()
                        && self.allocated_bytes.is_none()
                        && self.registry_type.is_none()
                        && self.value_read.is_none()
                }
                (
                    ExportOrigin::Registry(
                        origin @ (EvidenceOrigin::ExactRegistration | EvidenceOrigin::AppPaths),
                    ),
                    K::RegistryValue,
                ) => {
                    side.mode.origins().contains(&origin)
                        && self.owner == O::NotApplicable
                        && self.link_count.is_none()
                        && self.logical_bytes.is_some()
                        && self.allocated_bytes.is_none()
                        && self.registry_type.is_some()
                        && self.value_read.is_some()
                }
                _ => false,
            }
    }
}
#[derive(Clone, PartialEq, Eq, Serialize)]
struct ExportEntry {
    a: Option<ExportRow>,
    b: Option<ExportRow>,
    disposition: ExportDisposition,
}
impl ExportEntry {
    // Match the F11 source ordering: an incompatible file root takes
    // precedence over individual logical/physical/path ambiguity. Registry
    // grouping never receives a file-root or file-identity reason.
    fn comparability_matches(&self, comparability: SnapshotExportFileComparability) -> bool {
        use ExportDisposition as D;
        use SnapshotExportFileComparability as C;
        use SnapshotExportIncomparableReason as R;
        let Some(row) = self.a.as_ref().or(self.b.as_ref()) else {
            return false;
        };
        match row.origin {
            ExportOrigin::Registry(_) => !matches!(
                self.disposition,
                D::NotComparable(
                    R::RootUnavailable
                        | R::RootDifferent
                        | R::OriginDifferent
                        | R::AmbiguousPhysicalIdentity
                        | R::InvalidLiteralPath
                )
            ),
            ExportOrigin::File(_) => match comparability {
                C::NoOrdinaryRows => false,
                C::SameRecordedRoot => !matches!(
                    self.disposition,
                    D::NotComparable(R::RootUnavailable | R::RootDifferent | R::OriginDifferent)
                ),
                C::RootUnavailable => self.disposition == D::NotComparable(R::RootUnavailable),
                C::RootDifferent => self.disposition == D::NotComparable(R::RootDifferent),
                C::OriginDifferent => self.disposition == D::NotComparable(R::OriginDifferent),
            },
        }
    }
}
#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
struct ExportCounts {
    same_recorded_metadata: u32,
    different_recorded_metadata: u32,
    different_physical_identity: u32,
    only_a: u32,
    only_b: u32,
    not_comparable_a: u32,
    not_comparable_b: u32,
    excluded_shortcut_a: u32,
    excluded_shortcut_b: u32,
    excluded_unsupported_a: u32,
    excluded_unsupported_b: u32,
}
impl From<SnapshotDiffCounts> for ExportCounts {
    fn from(value: SnapshotDiffCounts) -> Self {
        Self {
            same_recorded_metadata: value.same_recorded_metadata,
            different_recorded_metadata: value.different_recorded_metadata,
            different_physical_identity: value.different_physical_identity,
            only_a: value.only_a,
            only_b: value.only_b,
            not_comparable_a: value.not_comparable_a,
            not_comparable_b: value.not_comparable_b,
            excluded_shortcut_a: value.excluded_shortcut_a,
            excluded_shortcut_b: value.excluded_shortcut_b,
            excluded_unsupported_a: value.excluded_unsupported_a,
            excluded_unsupported_b: value.excluded_unsupported_b,
        }
    }
}
impl From<ExportCounts> for SnapshotDiffCounts {
    fn from(value: ExportCounts) -> Self {
        Self {
            same_recorded_metadata: value.same_recorded_metadata,
            different_recorded_metadata: value.different_recorded_metadata,
            different_physical_identity: value.different_physical_identity,
            only_a: value.only_a,
            only_b: value.only_b,
            not_comparable_a: value.not_comparable_a,
            not_comparable_b: value.not_comparable_b,
            excluded_shortcut_a: value.excluded_shortcut_a,
            excluded_shortcut_b: value.excluded_shortcut_b,
            excluded_unsupported_a: value.excluded_unsupported_a,
            excluded_unsupported_b: value.excluded_unsupported_b,
        }
    }
}
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct SnapshotExportDocument {
    schema_version: u32,
    report_kind: ReportKind,
    scope: ReportScope,
    not_proof_of: [NotProofOf; 9],
    a: SnapshotExportSide,
    b: SnapshotExportSide,
    file_comparability: SnapshotExportFileComparability,
    counts: ExportCounts,
    entries: Vec<ExportEntry>,
}
impl SnapshotExportDocument {
    pub fn new(
        a: SnapshotExportSide,
        b: SnapshotExportSide,
        file_comparability: SnapshotFileComparability,
        counts: SnapshotDiffCounts,
        entries: &[SnapshotDiffEntry],
    ) -> Result<Self, DomainError> {
        a.validate()?;
        b.validate()?;
        if SnapshotDiffCounts::from_entries(entries, a.row_count, b.row_count, counts)? != counts {
            return Err(DomainError::InvalidMetadata);
        }
        let document = Self {
            schema_version: 1,
            report_kind: ReportKind::SnapshotComparison,
            scope: ReportScope::HistoricalOwnUser,
            not_proof_of: LIMITATIONS,
            a,
            b,
            file_comparability: file_comparability.into(),
            counts: counts.into(),
            entries: entries
                .iter()
                .map(|entry| ExportEntry {
                    a: entry.a.as_ref().map(ExportRow::from),
                    b: entry.b.as_ref().map(ExportRow::from),
                    disposition: entry.disposition.into(),
                })
                .collect(),
        };
        document.validate()?;
        Ok(document)
    }
    pub const fn schema_version(&self) -> u32 {
        self.schema_version
    }
    pub fn row_count(&self) -> u32 {
        self.entries.len() as u32
    }
    pub fn side_a(&self) -> &SnapshotExportSide {
        &self.a
    }
    pub fn side_b(&self) -> &SnapshotExportSide {
        &self.b
    }
    pub fn counts(&self) -> SnapshotDiffCounts {
        self.counts.into()
    }
    pub fn file_comparability(&self) -> SnapshotFileComparability {
        self.file_comparability.into()
    }
    /// Independent validation of the redacted projection used by the writer.
    /// The Store independently proves exact historical A/B provenance.
    pub fn validate(&self) -> Result<(), DomainError> {
        self.a.validate()?;
        self.b.validate()?;
        if self.schema_version != 1
            || self.report_kind != ReportKind::SnapshotComparison
            || self.scope != ReportScope::HistoricalOwnUser
            || self.not_proof_of != LIMITATIONS
            || self.a.primary != self.b.primary
            || self.a.mode != self.b.mode
            || self.a.file_scope != self.b.file_scope
            || self.entries.len() > MAX_SNAPSHOT_EXPORT_ROWS
        {
            return Err(DomainError::InvalidMetadata);
        }
        let expected = self.counts();
        let mut counts = SnapshotDiffCounts {
            excluded_shortcut_a: expected.excluded_shortcut_a,
            excluded_shortcut_b: expected.excluded_shortcut_b,
            excluded_unsupported_a: expected.excluded_unsupported_a,
            excluded_unsupported_b: expected.excluded_unsupported_b,
            ..SnapshotDiffCounts::default()
        };
        let mut a_positions = HashSet::new();
        let mut b_positions = HashSet::new();
        for entry in &self.entries {
            if !entry.comparability_matches(self.file_comparability) {
                return Err(DomainError::InvalidMetadata);
            }
            if let Some(row) = &entry.a
                && (!row.validate(&self.a) || !a_positions.insert(row.recorded_ordinal))
            {
                return Err(DomainError::InvalidMetadata);
            }
            if let Some(row) = &entry.b
                && (!row.validate(&self.b) || !b_positions.insert(row.recorded_ordinal))
            {
                return Err(DomainError::InvalidMetadata);
            }
            use ExportDisposition as D;
            match (entry.disposition, &entry.a, &entry.b) {
                (D::SameRecordedMetadata, Some(a), Some(b))
                    if a.origin == b.origin && a.metadata() == b.metadata() =>
                {
                    counts.same_recorded_metadata += 1
                }
                (D::RecordedMetadataDifferent, Some(a), Some(b))
                    if a.origin == b.origin && a.metadata() != b.metadata() =>
                {
                    counts.different_recorded_metadata += 1
                }
                (D::DifferentPhysicalIdentityAtRecordedPath, Some(a), Some(b))
                    if a.origin == b.origin && matches!(a.origin, ExportOrigin::File(_)) =>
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
        if counts != expected
            || a_positions.len() as u64
                + u64::from(counts.excluded_shortcut_a)
                + u64::from(counts.excluded_unsupported_a)
                != u64::from(self.a.row_count)
            || b_positions.len() as u64
                + u64::from(counts.excluded_shortcut_b)
                + u64::from(counts.excluded_unsupported_b)
                != u64::from(self.b.row_count)
        {
            return Err(DomainError::InvalidMetadata);
        }
        Ok(())
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotExportEncodingError {
    InvalidDocument,
    Limit,
    Unavailable,
}
struct BoundedOutput {
    bytes: Vec<u8>,
    error: Option<SnapshotExportEncodingError>,
}
impl Write for BoundedOutput {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let Some(next) = self
            .bytes
            .len()
            .checked_add(data.len())
            .filter(|&value| value <= MAX_SNAPSHOT_EXPORT_BYTES)
        else {
            self.error = Some(SnapshotExportEncodingError::Limit);
            return Err(io::Error::other("report limit"));
        };
        if next > self.bytes.capacity() {
            let capacity = next
                .max(self.bytes.capacity().saturating_mul(2))
                .min(MAX_SNAPSHOT_EXPORT_BYTES);
            if self
                .bytes
                .try_reserve_exact(capacity - self.bytes.len())
                .is_err()
            {
                self.error = Some(SnapshotExportEncodingError::Unavailable);
                return Err(io::Error::other("report allocation"));
            }
        }
        self.bytes.extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
/// Existing JSON v1 remains byte-exact. No partial payload leaves either
/// encoder. One shared allocation/append limit applies to every format.
pub fn encode_snapshot_export(
    document: &SnapshotExportDocument,
) -> Result<Vec<u8>, SnapshotExportEncodingError> {
    encode_snapshot_export_as(document, SnapshotExportFormat::Json)
}
pub fn encode_snapshot_export_as(
    document: &SnapshotExportDocument,
    format: SnapshotExportFormat,
) -> Result<Vec<u8>, SnapshotExportEncodingError> {
    document
        .validate()
        .map_err(|_| SnapshotExportEncodingError::InvalidDocument)?;
    let mut sink = BoundedOutput {
        bytes: Vec::new(),
        error: None,
    };
    match format {
        SnapshotExportFormat::Json => {
            serde_json::to_writer(&mut sink, document).map_err(|_| {
                sink.error
                    .unwrap_or(SnapshotExportEncodingError::Unavailable)
            })?;
            sink.write_all(b"\n").map_err(|_| {
                sink.error
                    .unwrap_or(SnapshotExportEncodingError::Unavailable)
            })?;
        }
        SnapshotExportFormat::Csv => formats::csv(document, &mut sink).map_err(|_| {
            sink.error
                .unwrap_or(SnapshotExportEncodingError::Unavailable)
        })?,
        SnapshotExportFormat::Html => formats::html(document, &mut sink).map_err(|_| {
            sink.error
                .unwrap_or(SnapshotExportEncodingError::Unavailable)
        })?,
    }
    Ok(sink.bytes)
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotExportWriteStatus {
    Saved,
    CreatedUnverified,
    AlreadyExists,
    CancelledBeforeCreate,
    ExpiredBeforeCreate,
    OwnerChangedBeforeCreate,
    InvalidDocument,
    UnsafeOrUnavailable,
    CreationUnconfirmed,
    OutcomeUnknown,
    Unsupported,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotExportWriteResult {
    pub status: SnapshotExportWriteStatus,
    /// Only actual acknowledged successful output byte writes, never an
    /// invented total on an uncertain creation or incomplete verification.
    pub bytes_written: u32,
}
impl SnapshotExportWriteResult {
    pub fn validate(self, expected_bytes: u32) -> Result<(), DomainError> {
        use SnapshotExportWriteStatus as S;
        if expected_bytes == 0
            || expected_bytes as usize > MAX_SNAPSHOT_EXPORT_BYTES
            || match self.status {
                S::Saved => self.bytes_written != expected_bytes,
                S::CreatedUnverified => self.bytes_written > expected_bytes,
                _ => self.bytes_written != 0,
            }
        {
            return Err(DomainError::InvalidMetadata);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_json_preserves_exact_sizes_and_rejects_false_write_ack() {
        let row = ExportRow {
            recorded_ordinal: 0,
            origin: ExportOrigin::File(EvidenceFileOrigin::StandardInstallRoot),
            kind: EvidenceObjectKind::File,
            logical_bytes: Some(u64::MAX),
            allocated_bytes: None,
            link_count: Some(1),
            registry_type: None,
            owner: SnapshotExportOwner::KnownCurrentUser,
            value_read: None,
        };
        let entry = ExportEntry {
            a: Some(row.clone()),
            b: None,
            disposition: ExportDisposition::OnlyObservedA,
        };
        assert!(entry.comparability_matches(SnapshotExportFileComparability::SameRecordedRoot));
        assert!(!entry.comparability_matches(SnapshotExportFileComparability::NoOrdinaryRows));
        assert!(!entry.comparability_matches(SnapshotExportFileComparability::RootDifferent));
        let incomparable = ExportEntry {
            disposition: ExportDisposition::NotComparable(
                SnapshotExportIncomparableReason::RootDifferent,
            ),
            ..entry
        };
        assert!(incomparable.comparability_matches(SnapshotExportFileComparability::RootDifferent));
        assert!(
            !incomparable.comparability_matches(SnapshotExportFileComparability::RootUnavailable)
        );
        let value = serde_json::to_value(row).expect("closed size metadata");
        assert_eq!(value["logical_bytes"], "18446744073709551615");
        assert!(value["allocated_bytes"].is_null());
        let mut sink = BoundedOutput {
            bytes: Vec::new(),
            error: None,
        };
        sink.write_all(&vec![b' '; MAX_SNAPSHOT_EXPORT_BYTES])
            .expect("exact cap");
        assert!(sink.write_all(b"!").is_err());
        assert_eq!(sink.bytes.len(), MAX_SNAPSHOT_EXPORT_BYTES);
        assert_eq!(sink.error, Some(SnapshotExportEncodingError::Limit));
        let mut result = SnapshotExportWriteResult {
            status: SnapshotExportWriteStatus::Saved,
            bytes_written: 1,
        };
        assert!(result.validate(2).is_err());
        result.status = SnapshotExportWriteStatus::CreatedUnverified;
        assert!(result.validate(2).is_ok());
        result.status = SnapshotExportWriteStatus::AlreadyExists;
        assert!(result.validate(2).is_err());
    }
}
