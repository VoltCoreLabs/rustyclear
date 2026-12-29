//! Bounded observations of the selected registered package's reported direct
//! graph. Identity matching is not a new registration or ownership proof.
use crate::{
    DomainError, PackageCatalogEntry, PackageCatalogSnapshot, PackageIdentity, PackageScanId,
    RegisteredPackageId, TimestampMs, UserSid,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Documented PACKAGE_GRAPH_MAX_SIZE, including the selected head.
pub const MAX_PACKAGE_DEPENDENCY_ROWS: u32 = 641;
pub const MAX_PACKAGE_DEPENDENCY_REPORTS: u32 = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageDependencyTarget {
    pub scan_id: PackageScanId,
    pub catalogue_revision: u32,
    pub selected_id: RegisteredPackageId,
}
impl PackageDependencyTarget {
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackageDependencyStatus {
    Complete,
    Cancelled,
    Unavailable,
    Unsupported,
    OwnerChanged,
    Changed,
    Limit,
    NotRegistered,
    InvalidMetadata,
}

/// Two actual read-only samples, not serializable. Only Complete retains
/// a head and agreeing, deduplicated related identities; failure carries no
/// candidate data. Unmatched identities must not leave the worker/Store.
pub struct PackageDependencyNative {
    pub owner: Option<UserSid>,
    pub head: Option<PackageIdentity>,
    pub started_at: Option<TimestampMs>,
    pub finished_at: Option<TimestampMs>,
    pub status: PackageDependencyStatus,
    pub first_examined: u32,
    pub second_examined: u32,
    pub first_duplicates: u32,
    pub second_duplicates: u32,
    pub related: Vec<PackageIdentity>,
}
impl PackageDependencyNative {
    pub fn validate_complete(
        &self,
        owner: &UserSid,
        identity: &PackageIdentity,
    ) -> Result<(), DomainError> {
        if self.status != PackageDependencyStatus::Complete
            || self.owner.as_ref() != Some(owner)
            || !matches!((self.started_at,self.finished_at),(Some(a),Some(b)) if a<=b)
            || self.first_examined > MAX_PACKAGE_DEPENDENCY_ROWS
            || self.first_examined != self.second_examined
            || self.first_duplicates != self.second_duplicates
            || self.related.len() >= MAX_PACKAGE_DEPENDENCY_ROWS as usize
            || (self.related.len() as u32)
                .checked_add(1)
                .and_then(|n| n.checked_add(self.first_duplicates))
                != Some(self.first_examined)
        {
            return Err(DomainError::InvalidMetadata);
        }
        let head = self.head.as_ref().ok_or(DomainError::InvalidIdentity)?;
        head.validate_owner(owner)?;
        identity.validate_owner(owner)?;
        if !head.same_identity(identity) {
            return Err(DomainError::InvalidIdentity);
        }
        let mut keys = BTreeSet::new();
        keys.insert(head.logical_full_name());
        for peer in &self.related {
            peer.validate_owner(owner)?;
            if !keys.insert(peer.logical_full_name()) {
                return Err(DomainError::InvalidIdentity);
            }
        }
        Ok(())
    }
}

/// Historical, complete for the exact documented API filter only. Related
/// IDs refer to the same saved package snapshot; unmatched identities are
/// counted, never persisted. No peer lookup/registration/authority implied.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageDependencyReport {
    pub target: PackageDependencyTarget,
    pub revision: u32,
    pub started_at: TimestampMs,
    pub finished_at: TimestampMs,
    pub first_examined: u32,
    pub second_examined: u32,
    pub first_duplicates: u32,
    pub second_duplicates: u32,
    pub known: Vec<RegisteredPackageId>,
    pub unmatched: u32,
}
impl PackageDependencyReport {
    pub fn from_native(
        native: &PackageDependencyNative,
        snapshot: &PackageCatalogSnapshot,
        target: PackageDependencyTarget,
        revision: u32,
    ) -> Result<Self, DomainError> {
        let entry = target.entry(snapshot)?;
        let owner = snapshot
            .summary
            .owner
            .as_ref()
            .ok_or(DomainError::InvalidIdentity)?;
        native.validate_complete(owner, &entry.metadata.identity)?;
        let mut by_name = BTreeMap::new();
        for row in &snapshot.rows {
            if by_name
                .insert(row.metadata.identity.logical_full_name(), row)
                .is_some()
            {
                return Err(DomainError::InvalidIdentity);
            }
        }
        let mut known = Vec::new();
        let mut unmatched = 0u32;
        for peer in &native.related {
            if let Some(row) = by_name.get(&peer.logical_full_name()) {
                if !row.metadata.identity.same_identity(peer) {
                    return Err(DomainError::InvalidIdentity);
                }
                known.push(row.id);
            } else {
                unmatched += 1;
            }
        }
        known.sort_unstable_by_key(|id| id.as_uuid());
        let report = Self {
            target,
            revision,
            started_at: native.started_at.ok_or(DomainError::InvalidTimestamp)?,
            finished_at: native.finished_at.ok_or(DomainError::InvalidTimestamp)?,
            first_examined: native.first_examined,
            second_examined: native.second_examined,
            first_duplicates: native.first_duplicates,
            second_duplicates: native.second_duplicates,
            known,
            unmatched,
        };
        report.validate_for_snapshot(snapshot)?;
        Ok(report)
    }
    pub fn validate_for_snapshot(
        &self,
        snapshot: &PackageCatalogSnapshot,
    ) -> Result<(), DomainError> {
        self.target.entry(snapshot)?;
        if self.revision == 0
            || self.started_at > self.finished_at
            || snapshot
                .summary
                .finished_at
                .is_none_or(|at| at > self.started_at)
            || self.first_examined > MAX_PACKAGE_DEPENDENCY_ROWS
            || self.first_examined != self.second_examined
            || self.first_duplicates != self.second_duplicates
            || self.known.len() >= MAX_PACKAGE_DEPENDENCY_ROWS as usize
            || (self.known.len() as u32)
                .checked_add(self.unmatched)
                .and_then(|n| n.checked_add(self.first_duplicates))
                .and_then(|n| n.checked_add(1))
                != Some(self.first_examined)
        {
            return Err(DomainError::InvalidMetadata);
        }
        let ids: BTreeSet<_> = snapshot.rows.iter().map(|row| row.id.as_uuid()).collect();
        if self
            .known
            .windows(2)
            .any(|pair| pair[0].as_uuid() >= pair[1].as_uuid())
            || self
                .known
                .iter()
                .any(|id| *id == self.target.selected_id || !ids.contains(&id.as_uuid()))
        {
            return Err(DomainError::InvalidIdentity);
        }
        Ok(())
    }
}
