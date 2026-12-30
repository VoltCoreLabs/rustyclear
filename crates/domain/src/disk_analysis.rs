//! A bounded projection of one immutable recorded graph. Known byte sums are
//! historical metadata, not drive occupancy, current sizes or reclaimable bytes.
use crate::{DomainError, EvidenceFileOrigin, MAX_EVIDENCE_OBJECTS, ObjectId, snapshot_label_safe};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DiskRowCounts {
    pub file_rows: u32,
    pub directory_rows: u32,
    pub excluded_registry: u32,
    pub excluded_shortcut: u32,
    pub excluded_unsupported: u32,
}
impl DiskRowCounts {
    pub fn validate(self, row_count: u32) -> Result<(), DomainError> {
        let actual = self
            .file_rows
            .checked_add(self.directory_rows)
            .and_then(|v| v.checked_add(self.excluded_registry))
            .and_then(|v| v.checked_add(self.excluded_shortcut))
            .and_then(|v| v.checked_add(self.excluded_unsupported));
        if actual != Some(row_count) || row_count as usize > MAX_EVIDENCE_OBJECTS {
            return Err(DomainError::InvalidMetadata);
        }
        Ok(())
    }
}

/// The unit for known/unknown is a distinct recorded physical FileID, not a
/// pathname. An actual measured zero is different from no known observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DiskMetric {
    pub known_ids: u32,
    pub unknown_ids: u32,
    pub known_bytes: u128,
}
impl DiskMetric {
    pub fn from_value(value: Option<u64>) -> Self {
        match value {
            Some(bytes) => Self {
                known_ids: 1,
                unknown_ids: 0,
                known_bytes: u128::from(bytes),
            },
            None => Self {
                known_ids: 0,
                unknown_ids: 1,
                known_bytes: 0,
            },
        }
    }
    fn validate(self, physical_ids: u32) -> bool {
        self.known_ids.checked_add(self.unknown_ids) == Some(physical_ids)
            && self.known_bytes <= u128::from(self.known_ids) * u128::from(u64::MAX)
    }
    fn checked_add(self, other: Self) -> Result<Self, DomainError> {
        Ok(Self {
            known_ids: self
                .known_ids
                .checked_add(other.known_ids)
                .ok_or(DomainError::InvalidMetadata)?,
            unknown_ids: self
                .unknown_ids
                .checked_add(other.unknown_ids)
                .ok_or(DomainError::InvalidMetadata)?,
            known_bytes: self
                .known_bytes
                .checked_add(other.known_bytes)
                .ok_or(DomainError::InvalidMetadata)?,
        })
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DiskTotals {
    pub file_rows: u32,
    pub physical_ids: u32,
    /// Number of sampled identities with any observed link count > 1, not a
    /// finding of a shared owner or an estimate of removable bytes.
    pub multi_link_ids: u32,
    pub logical: DiskMetric,
    pub allocated: DiskMetric,
}
impl DiskTotals {
    pub fn from_file(logical: Option<u64>, allocated: Option<u64>, link_count: u32) -> Self {
        Self {
            file_rows: 1,
            physical_ids: 1,
            multi_link_ids: u32::from(link_count > 1),
            logical: DiskMetric::from_value(logical),
            allocated: DiskMetric::from_value(allocated),
        }
    }
    pub fn validate(self) -> Result<(), DomainError> {
        if self.file_rows as usize > MAX_EVIDENCE_OBJECTS
            || self.physical_ids > self.file_rows
            || (self.physical_ids == 0) != (self.file_rows == 0)
            || self.multi_link_ids > self.physical_ids
            || !self.logical.validate(self.physical_ids)
            || !self.allocated.validate(self.physical_ids)
        {
            return Err(DomainError::InvalidMetadata);
        }
        Ok(())
    }
    pub fn checked_add(self, other: Self) -> Result<Self, DomainError> {
        self.validate()?;
        other.validate()?;
        let sum = Self {
            file_rows: self
                .file_rows
                .checked_add(other.file_rows)
                .ok_or(DomainError::InvalidMetadata)?,
            physical_ids: self
                .physical_ids
                .checked_add(other.physical_ids)
                .ok_or(DomainError::InvalidMetadata)?,
            multi_link_ids: self
                .multi_link_ids
                .checked_add(other.multi_link_ids)
                .ok_or(DomainError::InvalidMetadata)?,
            logical: self.logical.checked_add(other.logical)?,
            allocated: self.allocated.checked_add(other.allocated)?,
        };
        sum.validate()?;
        Ok(sum)
    }
}
#[derive(Clone, PartialEq, Eq)]
pub struct DiskBranch {
    pub directory_ordinal: u32,
    pub directory_object: ObjectId,
    /// Exact recorded relative component, suppressed when not safe to display.
    pub label: Option<String>,
    pub totals: DiskTotals,
}
#[derive(Clone, PartialEq, Eq)]
pub struct DiskFile {
    pub ordinal: u32,
    pub object: ObjectId,
    /// None means an actual direct file of the recorded root. Some refers to
    /// an observed direct directory row, never a manufactured parent entry.
    pub branch_ordinal: Option<u32>,
    pub label: Option<String>,
    pub logical_bytes: Option<u64>,
    pub allocated_bytes: Option<u64>,
    pub link_count: u32,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiskAnalysisUnavailable {
    NoOrdinaryRows,
    RootUnavailable,
}
#[derive(Clone, PartialEq, Eq)]
pub struct DiskObservation {
    pub root_label: Option<String>,
    pub origin: EvidenceFileOrigin,
    pub totals: DiskTotals,
    pub root_files: DiskTotals,
    pub branches: Vec<DiskBranch>,
    pub files: Vec<DiskFile>,
    pub ambiguous: DiskTotals,
    pub unclassified: DiskTotals,
    /// Unconfirmed recorded scope/owner/literal path, not proof of a physical
    /// location outside the root. No known bytes in this bucket.
    pub outside_qualified_scope: DiskTotals,
}
#[derive(Clone, PartialEq, Eq)]
pub enum DiskAnalysis {
    Unavailable(DiskAnalysisUnavailable),
    Observed(Box<DiskObservation>),
}
fn label_valid(label: &Option<String>) -> bool {
    label.as_deref().is_none_or(snapshot_label_safe)
}
impl DiskObservation {
    pub fn validate(&self, counts: DiskRowCounts, row_count: u32) -> Result<(), DomainError> {
        counts.validate(row_count)?;
        if !matches!(
            self.origin,
            EvidenceFileOrigin::StandardInstallRoot | EvidenceFileOrigin::SelectedLocalLowRoot
        ) || !label_valid(&self.root_label)
            || counts.directory_rows == 0
            || self.branches.len() >= counts.directory_rows as usize
            || self.files.len() > counts.file_rows as usize
            || self.totals.file_rows != counts.file_rows
        {
            return Err(DomainError::InvalidMetadata);
        }
        let mut ordinals = HashSet::new();
        let mut objects = HashSet::new();
        let mut branches = HashMap::new();
        for branch in &self.branches {
            if branch.directory_ordinal >= row_count
                || !ordinals.insert(branch.directory_ordinal)
                || !objects.insert(branch.directory_object)
                || !label_valid(&branch.label)
                || branch.totals.file_rows == 0
            {
                return Err(DomainError::InvalidMetadata);
            }
            branches.insert(branch.directory_ordinal, DiskTotals::default());
        }
        let mut root = DiskTotals::default();
        for file in &self.files {
            if file.ordinal >= row_count
                || !ordinals.insert(file.ordinal)
                || !objects.insert(file.object)
                || !label_valid(&file.label)
                || file.link_count == 0
                || file.logical_bytes.is_none()
            {
                return Err(DomainError::InvalidMetadata);
            }
            let target = match file.branch_ordinal {
                Some(key) => branches.get_mut(&key).ok_or(DomainError::InvalidMetadata)?,
                None => &mut root,
            };
            *target = target.checked_add(DiskTotals::from_file(
                file.logical_bytes,
                file.allocated_bytes,
                file.link_count,
            ))?;
        }
        if self.root_files != root {
            return Err(DomainError::InvalidMetadata);
        }
        let mut sum = root;
        for branch in &self.branches {
            if branches.get(&branch.directory_ordinal) != Some(&branch.totals) {
                return Err(DomainError::InvalidMetadata);
            }
            sum = sum.checked_add(branch.totals)?;
        }
        if self.outside_qualified_scope.logical.known_ids != 0
            || self.outside_qualified_scope.allocated.known_ids != 0
            || self.unclassified.file_rows != self.unclassified.physical_ids
        {
            return Err(DomainError::InvalidMetadata);
        }
        for unassigned in [
            self.ambiguous,
            self.unclassified,
            self.outside_qualified_scope,
        ] {
            sum = sum.checked_add(unassigned)?;
        }
        if sum != self.totals {
            return Err(DomainError::InvalidMetadata);
        }
        Ok(())
    }
}
impl DiskAnalysis {
    pub fn validate(&self, counts: DiskRowCounts, row_count: u32) -> Result<(), DomainError> {
        counts.validate(row_count)?;
        match self {
            Self::Unavailable(DiskAnalysisUnavailable::NoOrdinaryRows)
                if counts.file_rows != 0 || counts.directory_rows != 0 =>
            {
                Err(DomainError::InvalidMetadata)
            }
            Self::Unavailable(_) => Ok(()),
            Self::Observed(value) => value.validate(counts, row_count),
        }
    }
}
