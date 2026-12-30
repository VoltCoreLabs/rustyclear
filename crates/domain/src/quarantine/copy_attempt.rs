//! Single-file backup-only evidence and the dedicated effect summary. Neither
//! an observation nor the persisted origin authorizes a source mutation.
use super::{
    QuarantineFileSourceSample, QuarantineManifest, QuarantineMetadataStatus,
    QuarantinePayloadReceipt, QuarantineSettings,
};
use crate::{
    ActualChange, ApplicationId, ApplicationScope, DomainError, EvidenceFileScope,
    EvidenceMsiRegistryScope, EvidenceMsiScope, EvidenceMsiServiceScope, EvidenceScanId,
    EvidenceScanMode, EvidenceScanScope, FailureKind, FailureStage, IdentityKey,
    InstallationSource, KnownChange, ObjectId, ObjectLocation, ObjectRef, OperationFailure,
    OperationStatus, PlanId, PlanRevision, Protection, QuarantineId, RegistryHive, RegistryView,
    SkipReason, StepDisposition, StepKey, TimestampMs, UserSid, WindowsText,
    package_location_displayable, standard_review_label_safe,
};
use serde::{Deserialize, Serialize};

pub const MAX_QUARANTINE_COPY_BYTES: u64 = 64 * 1024 * 1024;
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuarantineCopyTarget {
    pub application_id: ApplicationId,
    pub review_plan_id: PlanId,
    pub review_revision: PlanRevision,
    pub graph_id: EvidenceScanId,
    pub object_id: ObjectId,
}
pub fn quarantine_copy_path_safe(path: &WindowsText) -> bool {
    path.as_wide().len() <= 259
        && path.as_wide().iter().all(|unit| !matches!(unit, 37 | 126))
        && crate::snapshot_literal_file_path_valid(path)
        && package_location_displayable(path)
        && String::from_utf16(path.as_wide()).is_ok_and(|s| standard_review_label_safe(&s, 259))
}
/// No source selection by a UI path. Both exact objects come from the already
/// accepted selected graph and this current qualified scope.
#[derive(Clone)]
pub struct QuarantineFileCopyBinding {
    pub owner: UserSid,
    pub target: QuarantineCopyTarget,
    pub scope: EvidenceScanScope,
    pub root: ObjectRef,
    pub source: ObjectRef,
}
impl QuarantineFileCopyBinding {
    pub fn validate(&self) -> Result<(), DomainError> {
        self.scope.validate()?;
        self.root.validate()?;
        self.source.validate()?;
        let (
            ObjectLocation::File {
                path: root_path,
                identity: Some(root_id),
                owner_sid: Some(root_owner),
            },
            ObjectLocation::File {
                path: source_path,
                identity: Some(source_id),
                owner_sid: Some(source_owner),
            },
        ) = (&self.root.location, &self.source.location)
        else {
            return Err(DomainError::InvalidQuarantine);
        };
        let root = root_path.as_wide();
        let source = source_path.as_wide();
        if self.scope.mode != EvidenceScanMode::Quick
            || self.scope.file_scope != EvidenceFileScope::InstallTreeOnly
            || self.scope.msi_scope != EvidenceMsiScope::NotRequested
            || self.scope.msi_registry_scope != EvidenceMsiRegistryScope::NotRequested
            || self.scope.msi_service_scope != EvidenceMsiServiceScope::NotRequested
            || self.scope.msi_binding.is_some()
            || self.scope.executable_hint.is_some()
            || !self.scope.shortcut_hints.is_empty()
            || self.scope.shortcut_hints_limited
            || self.scope.application.id != self.target.application_id
            || self.scope.application.scope != ApplicationScope::User(self.owner.clone())
            || self.scope.application.installation_source != InstallationSource::Arp
            || self.scope.application.protection == Protection::Protected
            || !matches!(&self.scope.application.identity,IdentityKey::Arp{hive:RegistryHive::User(sid),view:RegistryView::Shared,..} if sid==&self.owner)
            || self.scope.registrations.as_slice() != [self.scope.application.identity.clone()]
            || self.scope.application.install_location.as_ref() != Some(root_path)
            || self.source.id != self.target.object_id
            || self.root.id == self.source.id
            || root_owner != &self.owner
            || source_owner != &self.owner
            || root_id == source_id
            || root_id.volume_serial != source_id.volume_serial
            || !quarantine_copy_path_safe(root_path)
            || !quarantine_copy_path_safe(source_path)
            || source.len() <= root.len() + 1
            || source.get(..root.len()) != Some(root)
            || source.get(root.len()) != Some(&92)
            || self
                .source
                .snapshot
                .logical_bytes
                .is_none_or(|n| n > MAX_QUARANTINE_COPY_BYTES)
            || self.source.snapshot.allocated_bytes.is_none()
            || self.source.snapshot.content_sha256.is_some()
            || self.root.snapshot.logical_bytes.is_some()
            || self.root.snapshot.allocated_bytes.is_some()
            || self.root.snapshot.content_sha256.is_some()
        {
            return Err(DomainError::InvalidQuarantine);
        }
        Ok(())
    }
    pub fn same_binding(&self, other: &Self) -> bool {
        self.validate().is_ok()
            && other.validate().is_ok()
            && self.owner == other.owner
            && self.target == other.target
            && self.root == other.root
            && self.source == other.source
            && self.scope.application == other.scope.application
            && self.scope.registrations == other.scope.registrations
            && self.scope.competing_roots == other.scope.competing_roots
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuarantineCopyReviewStatus {
    QualifiedMetadata,
    Changed,
    UnsafeOrUnavailable,
    AccessDenied,
    Limit,
    Cancelled,
    OwnerChanged,
    Unsupported,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuarantineCopyVaultStatus {
    ExistingQualified,
    Absent,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuarantineCopyReview {
    pub status: QuarantineCopyReviewStatus,
    pub started_at: Option<TimestampMs>,
    pub finished_at: Option<TimestampMs>,
    pub vault: Option<QuarantineCopyVaultStatus>,
}
impl QuarantineCopyReview {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.finished_at.is_some() && self.started_at.is_none()
            || matches!((self.started_at,self.finished_at),(Some(a),Some(b)) if a>b)
            || (self.status == QuarantineCopyReviewStatus::QualifiedMetadata)
                != self.vault.is_some()
            || self.vault.is_some() && self.finished_at.is_none()
        {
            return Err(DomainError::InvalidQuarantine);
        }
        Ok(())
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineCopyVaultEffect {
    NotAttempted,
    ExistingQualified,
    CollisionNoWrite,
    CreationUnconfirmed,
    Created,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineCopyPayloadEffect {
    NotAttempted,
    CollisionNoWrite,
    CreationUnconfirmed,
    Created,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineCopyDisposition {
    NotAttempted,
    CollisionNoWrite,
    NoOutput,
    CreationUnconfirmed,
    CreatedUnverified,
    Verified,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineCopyReason {
    Cancelled,
    Expired,
    Changed,
    UnsafeOrUnavailable,
    Io,
    Collision,
    Limit,
    GateUnavailable,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuarantineCopyIo {
    pub source_requested: u64,
    pub source_read: u64,
    pub payload_write_requested: u64,
    pub payload_written: u64,
    pub payload_read_requested: u64,
    pub payload_read: u64,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuarantineCopyObservation {
    pub started_at: Option<TimestampMs>,
    pub finished_at: Option<TimestampMs>,
    pub vault_effect: QuarantineCopyVaultEffect,
    pub payload_effect: QuarantineCopyPayloadEffect,
    pub disposition: QuarantineCopyDisposition,
    pub reason: Option<QuarantineCopyReason>,
    pub io: QuarantineCopyIo,
}
impl QuarantineCopyObservation {
    pub fn validate(&self, expected: u64) -> Result<(), DomainError> {
        use QuarantineCopyDisposition as D;
        use QuarantineCopyPayloadEffect as P;
        use QuarantineCopyVaultEffect as V;
        let io = &self.io;
        if expected > MAX_QUARANTINE_COPY_BYTES
            || self.finished_at.is_some() && self.started_at.is_none()
            || matches!((self.started_at,self.finished_at),(Some(a),Some(b)) if a>b)
            || (self.disposition == D::Verified) != self.reason.is_none()
            || io.source_requested > expected * 2 + 2
            || io.source_read > io.source_requested
            || io.payload_write_requested > expected
            || io.payload_written > io.payload_write_requested
            || io.payload_read_requested > expected + 1
            || io.payload_read > io.payload_read_requested
            || (self.vault_effect != V::NotAttempted
                || self.payload_effect != P::NotAttempted
                || *io != QuarantineCopyIo::default())
                && self.started_at.is_none()
            || self.payload_effect != P::NotAttempted
                && !matches!(self.vault_effect, V::ExistingQualified | V::Created)
            || self.payload_effect != P::Created
                && (io.payload_write_requested != 0 || io.payload_read_requested != 0)
            || self.payload_effect != P::Created && io.source_requested != 0
        {
            return Err(DomainError::InvalidQuarantine);
        }
        let created = self.vault_effect == V::Created || self.payload_effect == P::Created;
        let unconfirmed = self.vault_effect == V::CreationUnconfirmed
            || self.payload_effect == P::CreationUnconfirmed;
        let collision =
            self.vault_effect == V::CollisionNoWrite || self.payload_effect == P::CollisionNoWrite;
        let valid = match self.disposition {
            D::Verified => {
                self.payload_effect == P::Created
                    && self.finished_at.is_some()
                    && io.source_requested == expected * 2 + 2
                    && io.source_read == expected * 2
                    && io.payload_write_requested == expected
                    && io.payload_written == expected
                    && io.payload_read_requested == expected + 1
                    && io.payload_read == expected
            }
            D::CreatedUnverified => created,
            D::CreationUnconfirmed => unconfirmed && !created,
            D::CollisionNoWrite => {
                collision
                    && !created
                    && !unconfirmed
                    && self.reason == Some(QuarantineCopyReason::Collision)
            }
            D::NoOutput => !created && !unconfirmed && !collision,
            D::NotAttempted => {
                !created && !unconfirmed && !collision && self.payload_effect == P::NotAttempted
            }
        };
        if !valid {
            return Err(DomainError::InvalidQuarantine);
        }
        Ok(())
    }
    pub fn journal_disposition(&self, expected: u64) -> Result<StepDisposition, DomainError> {
        self.validate(expected)?;
        use QuarantineCopyDisposition as D;
        Ok(match self.disposition {
            D::Verified => StepDisposition::Completed {
                change: KnownChange::Changed,
            },
            D::NotAttempted | D::NoOutput | D::CollisionNoWrite
                if self.reason == Some(QuarantineCopyReason::Cancelled) =>
            {
                StepDisposition::Cancelled {
                    change: ActualChange::Unchanged,
                }
            }
            D::NotAttempted | D::NoOutput | D::CollisionNoWrite => StepDisposition::Skipped {
                reason: if self.reason == Some(QuarantineCopyReason::Changed) {
                    SkipReason::PreconditionsChanged
                } else {
                    SkipReason::NotApplicable
                },
            },
            D::CreatedUnverified | D::CreationUnconfirmed => StepDisposition::Uncertain {
                failure: OperationFailure {
                    kind: FailureKind::Unknown,
                    stage: FailureStage::BackingUp,
                    code: None,
                },
            },
        })
    }
    pub fn final_status(&self, expected: u64) -> Result<OperationStatus, DomainError> {
        Ok(match self.journal_disposition(expected)? {
            StepDisposition::Completed { .. } => OperationStatus::PartiallyCompleted,
            StepDisposition::Cancelled { .. } => OperationStatus::Cancelled,
            StepDisposition::Skipped { .. } => OperationStatus::Failed,
            _ => OperationStatus::BackingUp,
        })
    }
}
pub struct QuarantineCopyNative {
    pub observation: QuarantineCopyObservation,
    pub receipt: Option<QuarantinePayloadReceipt>,
    pub source: Option<QuarantineFileSourceSample>,
}
impl QuarantineCopyNative {
    pub fn validate_manifest(&self, manifest: &QuarantineManifest) -> Result<(), DomainError> {
        manifest.validate()?;
        self.observation.validate(manifest.expected_bytes)?;
        if let Some(start) = self.observation.started_at
            && start < manifest.created_at
        {
            return Err(DomainError::InvalidQuarantine);
        }
        match (&self.receipt, &self.source, self.observation.disposition) {
            (Some(receipt), Some(source), QuarantineCopyDisposition::Verified) => {
                receipt.validate_manifest(manifest)?;
                let ObjectLocation::File {
                    identity: Some(original),
                    ..
                } = &manifest.original.location
                else {
                    return Err(DomainError::InvalidQuarantine);
                };
                if receipt.metadata != QuarantineMetadataStatus::Partial
                    || receipt.vault_identity.volume_serial != original.volume_serial
                    || receipt.vault_identity == *original
                    || receipt.payload_identity == *original
                    || source.identity != *original
                    || source.bytes != receipt.bytes
                    || source.sha256 != receipt.sha256
                    || source.last_write == 0
                    || manifest
                        .original
                        .snapshot
                        .content_sha256
                        .is_some_and(|sha| sha != source.sha256)
                    || source.observed_at < receipt.verified_at
                    || source.observed_at < manifest.original.snapshot.observed_at
                    || self
                        .observation
                        .started_at
                        .is_none_or(|at| at > receipt.verified_at)
                    || self
                        .observation
                        .finished_at
                        .is_none_or(|at| at < source.observed_at)
                {
                    return Err(DomainError::InvalidQuarantine);
                }
            }
            (None, None, d) if d != QuarantineCopyDisposition::Verified => {}
            _ => return Err(DomainError::InvalidQuarantine),
        }
        Ok(())
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuarantineCopyAttemptOrigin {
    pub key: StepKey,
    pub plan_id: PlanId,
    pub plan_revision: PlanRevision,
    pub manifest_id: QuarantineId,
    pub target: QuarantineCopyTarget,
    pub root_object: ObjectId,
    pub proof_at: TimestampMs,
    pub confirmed_at: TimestampMs,
    pub settings: QuarantineSettings,
    pub reserved_before: u64,
    pub expected_bytes: u64,
    pub content_copy_consent: bool,
}
impl QuarantineCopyAttemptOrigin {
    pub fn validate(&self) -> Result<(), DomainError> {
        self.key.validate()?;
        if self.key.step_index != 0
            || self.key.attempt.get() != 1
            || self.plan_revision.get() != 1
            || self.plan_id == self.target.review_plan_id
            || self.root_object == self.target.object_id
            || self.proof_at > self.confirmed_at
            || self.settings.revision == 0
            || !self.content_copy_consent
            || self.expected_bytes > MAX_QUARANTINE_COPY_BYTES
            || self
                .reserved_before
                .checked_add(self.expected_bytes)
                .is_none_or(|n| n > self.settings.quota.bytes())
        {
            return Err(DomainError::InvalidQuarantine);
        }
        Ok(())
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantineCopyAttemptRecord {
    pub origin: QuarantineCopyAttemptOrigin,
    pub observation: Option<QuarantineCopyObservation>,
    pub reconciliation_required: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn backup_copy_effects_and_eof_counts_are_distinct() {
        let mut observed = QuarantineCopyObservation {
            started_at: None,
            finished_at: None,
            vault_effect: QuarantineCopyVaultEffect::NotAttempted,
            payload_effect: QuarantineCopyPayloadEffect::NotAttempted,
            disposition: QuarantineCopyDisposition::NotAttempted,
            reason: Some(QuarantineCopyReason::GateUnavailable),
            io: QuarantineCopyIo::default(),
        };
        assert_eq!(
            observed.final_status(64).ok(),
            Some(OperationStatus::Failed)
        );
        let at = Some(TimestampMs::new(1).expect("synthetic time"));
        observed.started_at = at;
        observed.finished_at = at;
        observed.vault_effect = QuarantineCopyVaultEffect::Created;
        assert!(observed.validate(64).is_err());
        observed.disposition = QuarantineCopyDisposition::CreatedUnverified;
        assert_eq!(
            observed.final_status(64).ok(),
            Some(OperationStatus::BackingUp)
        );
        observed.payload_effect = QuarantineCopyPayloadEffect::Created;
        observed.io = QuarantineCopyIo {
            source_requested: 130,
            source_read: 128,
            payload_write_requested: 64,
            payload_written: 64,
            payload_read_requested: 65,
            payload_read: 64,
        };
        observed.reason = None;
        observed.disposition = QuarantineCopyDisposition::Verified;
        assert_eq!(
            observed.final_status(64).ok(),
            Some(OperationStatus::PartiallyCompleted)
        );
        observed.io.payload_read_requested = 64;
        assert!(observed.validate(64).is_err());
    }
}
