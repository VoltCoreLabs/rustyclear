//! Selected package family data directory metadata. Four fixed immediate
//! scopes only, never child identities, paths, contents, ownership or cleanup.
use crate::{
    DomainError, MAX_PORTABLE_IMMEDIATE_ENTRIES, PackageCatalogEntry, PackageCatalogSnapshot,
    PackageIdentity, PackageScanId, PortableCoverage, PortableCoverageStatus, PortableTargetKind,
    RegisteredPackageId, TimestampMs, UserSid,
};
use serde::{Deserialize, Serialize};

pub const MAX_PACKAGE_DATA_REPORTS: u32 = 128;
pub const MAX_PACKAGE_DATA_IMMEDIATE_ENTRIES: u32 = 4 * MAX_PORTABLE_IMMEDIATE_ENTRIES;

/// Documented PACKAGE_PROPERTY_OPTIONAL/DEVELOPMENT_MODE/IS_IN_RELATED_SET/STATIC.
/// BASIC HEAD must not observe other bits, including framework/resource/bundle,
/// dynamic/hostruntime or unknown flags. Not a signature verification.
pub const fn package_data_head_flags_allowed(flags: u32) -> bool {
    flags & !(0x8 | 0x10000 | 0x40000 | 0x80000) == 0
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageDataCategory {
    LocalState,
    LocalCache,
    RoamingState,
    TempState,
}
impl PackageDataCategory {
    pub const ALL: [Self; 4] = [
        Self::LocalState,
        Self::LocalCache,
        Self::RoamingState,
        Self::TempState,
    ];
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageDataScope {
    pub local_state: bool,
    pub local_cache: bool,
    pub roaming_state: bool,
    pub temp_state: bool,
}
impl PackageDataScope {
    pub const fn requested(self, category: PackageDataCategory) -> bool {
        match category {
            PackageDataCategory::LocalState => self.local_state,
            PackageDataCategory::LocalCache => self.local_cache,
            PackageDataCategory::RoamingState => self.roaming_state,
            PackageDataCategory::TempState => self.temp_state,
        }
    }
    pub const fn is_empty(self) -> bool {
        !self.local_state && !self.local_cache && !self.roaming_state && !self.temp_state
    }
    pub fn validate(self) -> Result<(), DomainError> {
        if self.is_empty() {
            Err(DomainError::InvalidMetadata)
        } else {
            Ok(())
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    rename_all = "snake_case",
    tag = "status",
    content = "coverage",
    deny_unknown_fields
)]
pub enum PackageDataCategoryOutcome {
    NotRequested,
    NotRunLimit,
    Absent,
    Unavailable,
    Unsafe,
    Changed,
    /// Reuse the validated immediate-directory aggregate, not a Portable
    /// selection/identity. No child names, paths, file IDs or bytes of content.
    Sampled(PortableCoverage),
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageDataCategoryObservation {
    pub category: PackageDataCategory,
    pub outcome: PackageDataCategoryOutcome,
}
fn validate_categories(
    scope: PackageDataScope,
    rows: &[PackageDataCategoryObservation; 4],
) -> Result<(), DomainError> {
    scope.validate()?;
    let mut actual = false;
    let mut examined = 0u32;
    for (category, row) in PackageDataCategory::ALL.into_iter().zip(rows) {
        if row.category != category
            || scope.requested(category)
                == matches!(row.outcome, PackageDataCategoryOutcome::NotRequested)
        {
            return Err(DomainError::InvalidMetadata);
        }
        match row.outcome {
            PackageDataCategoryOutcome::Absent => actual = true,
            PackageDataCategoryOutcome::Sampled(coverage) => {
                coverage.validate(PortableTargetKind::Folder)?;
                // No fabricated empty partial/truncated category if no direct
                // child was examined. Actual exhausted empty is Complete.
                if coverage.entries_seen == 0 && coverage.status != PortableCoverageStatus::Complete
                {
                    return Err(DomainError::InvalidMetadata);
                }
                examined = examined
                    .checked_add(coverage.entries_seen)
                    .ok_or(DomainError::InvalidMetadata)?;
                actual = true;
            }
            _ => {}
        }
    }
    if !actual || examined > MAX_PACKAGE_DATA_IMMEDIATE_ENTRIES {
        return Err(DomainError::InvalidMetadata);
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackageDataStatus {
    Observed,
    RootAbsent,
    NotRegistered,
    Changed,
    OwnerChanged,
    Unavailable,
    Unsupported,
    Cancelled,
    Limit,
    InvalidMetadata,
    ProtectedOrUnknown,
}
/// Worker-only actual sampled material. A lost owner/registration/root or
/// other global failure discards all category data rather than inventing zero.
pub struct PackageDataNative {
    pub owner: Option<UserSid>,
    pub head: Option<PackageIdentity>,
    pub head_flags: Option<u32>,
    pub scope: PackageDataScope,
    pub started_at: Option<TimestampMs>,
    pub finished_at: Option<TimestampMs>,
    pub status: PackageDataStatus,
    pub categories: Option<[PackageDataCategoryObservation; 4]>,
}
impl PackageDataNative {
    pub fn validate_observed(
        &self,
        owner: &UserSid,
        identity: &PackageIdentity,
        scope: PackageDataScope,
    ) -> Result<(), DomainError> {
        if self.status != PackageDataStatus::Observed
            || self.owner.as_ref() != Some(owner)
            || self.scope != scope
            || !self.head_flags.is_some_and(package_data_head_flags_allowed)
            || !matches!((self.started_at,self.finished_at),(Some(a),Some(b)) if a<=b)
        {
            return Err(DomainError::InvalidMetadata);
        }
        identity.validate_owner(owner)?;
        let head = self.head.as_ref().ok_or(DomainError::InvalidIdentity)?;
        head.validate_owner(owner)?;
        // Unlike identity matching, the explicitly selected PFN folder spelling
        // is exact. A case-sensitive filesystem must not open another alias.
        if !head.same_identity(identity) || head.family_name != identity.family_name {
            return Err(DomainError::InvalidIdentity);
        }
        validate_categories(
            scope,
            self.categories
                .as_ref()
                .ok_or(DomainError::InvalidMetadata)?,
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageDataTarget {
    pub scan_id: PackageScanId,
    pub catalogue_revision: u32,
    pub selected_id: RegisteredPackageId,
}
impl PackageDataTarget {
    pub fn entry(
        self,
        snapshot: &PackageCatalogSnapshot,
    ) -> Result<&PackageCatalogEntry, DomainError> {
        if self.catalogue_revision == 0
            || self.catalogue_revision != snapshot.revision
            || self.scan_id != snapshot.summary.id
        {
            return Err(DomainError::InvalidIdentity);
        }
        snapshot
            .rows
            .iter()
            .find(|row| row.id == self.selected_id)
            .ok_or(DomainError::InvalidIdentity)
    }
}

/// One historical aggregate per exact owner-bound saved family, not a new
/// per-FullName observation or proof of ownership. The original selected
/// instance remains explicit, even when viewing from another saved version.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageDataReport {
    pub source: PackageDataTarget,
    pub source_identity: PackageIdentity,
    pub scope: PackageDataScope,
    pub revision: u32,
    pub started_at: TimestampMs,
    pub finished_at: TimestampMs,
    pub categories: [PackageDataCategoryObservation; 4],
}
impl PackageDataReport {
    pub fn from_native(
        native: &PackageDataNative,
        snapshot: &PackageCatalogSnapshot,
        source: PackageDataTarget,
        scope: PackageDataScope,
        revision: u32,
    ) -> Result<Self, DomainError> {
        let entry = source.entry(snapshot)?;
        if !entry.metadata.family_data_eligible() {
            return Err(DomainError::InvalidMetadata);
        }
        let owner = snapshot
            .summary
            .owner
            .as_ref()
            .ok_or(DomainError::InvalidIdentity)?;
        native.validate_observed(owner, &entry.metadata.identity, scope)?;
        let report = Self {
            source,
            source_identity: entry.metadata.identity.clone(),
            scope,
            revision,
            started_at: native.started_at.ok_or(DomainError::InvalidTimestamp)?,
            finished_at: native.finished_at.ok_or(DomainError::InvalidTimestamp)?,
            categories: native.categories.ok_or(DomainError::InvalidMetadata)?,
        };
        report.validate_for_snapshot(snapshot)?;
        Ok(report)
    }
    pub fn family_key(&self) -> String {
        self.source_identity.family_name.to_ascii_lowercase()
    }
    pub fn validate_for_snapshot(
        &self,
        snapshot: &PackageCatalogSnapshot,
    ) -> Result<(), DomainError> {
        let entry = self.source.entry(snapshot)?;
        let owner = snapshot
            .summary
            .owner
            .as_ref()
            .ok_or(DomainError::InvalidIdentity)?;
        self.source_identity.validate_owner(owner)?;
        if self.revision == 0
            || self.started_at > self.finished_at
            || snapshot
                .summary
                .finished_at
                .is_none_or(|at| at > self.started_at)
            || entry.metadata.identity != self.source_identity
            || !entry.metadata.family_data_eligible()
        {
            return Err(DomainError::InvalidMetadata);
        }
        validate_categories(self.scope, &self.categories)
    }
    pub fn validate_for_view(
        &self,
        target: PackageDataTarget,
        snapshot: &PackageCatalogSnapshot,
    ) -> Result<(), DomainError> {
        self.validate_for_snapshot(snapshot)?;
        let viewer = target.entry(snapshot)?;
        if !viewer
            .metadata
            .identity
            .family_name
            .eq_ignore_ascii_case(&self.source_identity.family_name)
        {
            return Err(DomainError::InvalidIdentity);
        }
        Ok(())
    }
}
