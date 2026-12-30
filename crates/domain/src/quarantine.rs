use crate::{
    ApplicationId, ApplicationScope, DomainError, FileIdentity, ObjectLocation, ObjectRef,
    OperationId, PlanId, PlanRevision, QuarantineId, RegistryHive, StepKey, TimestampMs,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

mod copy_attempt;
pub use copy_attempt::*;
mod file_lifecycle;
pub use file_lifecycle::*;
mod registry_lifecycle;
pub use registry_lifecycle::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineRetention {
    Days7,
    Days14,
    #[default]
    Days30,
    Days90,
    Forever,
}

impl QuarantineRetention {
    pub fn expires_at(self, created_at: TimestampMs) -> Result<Option<TimestampMs>, DomainError> {
        let days = match self {
            Self::Days7 => 7,
            Self::Days14 => 14,
            Self::Days30 => 30,
            Self::Days90 => 90,
            Self::Forever => return Ok(None),
        };
        let value = created_at
            .get()
            .checked_add(days * 86_400_000)
            .ok_or(DomainError::InvalidTimestamp)?;
        Ok(Some(TimestampMs::new(value)?))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineStatus {
    PendingVerification,
    Verified,
    NeedsReconciliation,
    Restored,
    Purged,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RestoreResult {
    NotAttempted,
    Completed,
    PartiallyCompleted,
    Failed,
}

/// Metadata for future real backups. A stored item is not proof that bytes exist.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineItem {
    pub id: QuarantineId,
    pub operation_id: OperationId,
    pub original: ObjectRef,
    /// Opaque backup reference, never a path from another user's data.
    pub backup_ref: Uuid,
    pub sha256: [u8; 32],
    pub stored_bytes: u64,
    pub created_at: TimestampMs,
    pub retention: QuarantineRetention,
    pub status: QuarantineStatus,
    pub restore_result: RestoreResult,
}

impl QuarantineItem {
    pub fn validate(&self) -> Result<(), DomainError> {
        self.original.validate()?;
        self.retention.expires_at(self.created_at)?;
        if self.backup_ref.is_nil()
            || (self.status == QuarantineStatus::Restored
                && self.restore_result != RestoreResult::Completed)
        {
            return Err(DomainError::InvalidQuarantine);
        }
        Ok(())
    }
}

// v16 metadata catalogue. Existing QuarantineItem remains a receipt-oriented
// historical shape; a pending intent never fabricates its mandatory digest.
pub const MAX_QUARANTINE_PAYLOAD_BYTES: u64 = 512 * 1024 * 1024;
pub const MAX_QUARANTINE_ITEMS: u32 = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineQuota {
    MiB512,
    GiB1,
    #[default]
    GiB2,
    GiB5,
    GiB10,
}
impl QuarantineQuota {
    pub const fn bytes(self) -> u64 {
        match self {
            Self::MiB512 => 512 * 1024 * 1024,
            Self::GiB1 => 1024 * 1024 * 1024,
            Self::GiB2 => 2 * 1024 * 1024 * 1024,
            Self::GiB5 => 5 * 1024 * 1024 * 1024,
            Self::GiB10 => 10 * 1024 * 1024 * 1024,
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuarantineSettings {
    pub revision: u32,
    pub retention: QuarantineRetention,
    pub quota: QuarantineQuota,
}
impl Default for QuarantineSettings {
    fn default() -> Self {
        Self {
            revision: 1,
            retention: QuarantineRetention::default(),
            quota: QuarantineQuota::default(),
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuarantinePayloadKind {
    File,
    RegistryValue,
}
/// Exact durable future Backup step link, not authorization or proof of effect.
/// A manifest is immutable after recording; no derived/orphan source adoption.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuarantineManifest {
    pub id: QuarantineId,
    pub backup_ref: Uuid,
    pub step: StepKey,
    pub plan_id: PlanId,
    pub plan_revision: PlanRevision,
    pub application_id: ApplicationId,
    pub scope: ApplicationScope,
    pub original: ObjectRef,
    pub kind: QuarantinePayloadKind,
    pub expected_bytes: u64,
    pub intent_at: TimestampMs,
    pub created_at: TimestampMs,
    pub retention: QuarantineRetention,
}
impl QuarantineManifest {
    pub fn validate(&self) -> Result<(), DomainError> {
        self.step.validate()?;
        self.original.validate()?;
        let ApplicationScope::User(owner) = &self.scope else {
            return Err(DomainError::InvalidQuarantine);
        };
        let supported = match (&self.kind, &self.original.location) {
            (
                QuarantinePayloadKind::File,
                ObjectLocation::File {
                    identity: Some(identity),
                    owner_sid: Some(actual),
                    ..
                },
            ) => identity.file_id != [0; 16] && actual == owner,
            (
                QuarantinePayloadKind::RegistryValue,
                ObjectLocation::RegistryValue {
                    hive: RegistryHive::User(actual),
                    ..
                },
            ) => actual == owner,
            _ => false,
        };
        if !supported
            || self.backup_ref.is_nil()
            || self.created_at < self.intent_at
            || self.expected_bytes > MAX_QUARANTINE_PAYLOAD_BYTES
            || self.original.snapshot.logical_bytes != Some(self.expected_bytes)
        {
            return Err(DomainError::InvalidQuarantine);
        }
        self.retention.expires_at(self.created_at)?;
        Ok(())
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineMetadataStatus {
    PreservedSupportedSubset,
    Partial,
    Unavailable,
    NotApplicable,
}
/// Historical actual adapter receipt. Digest comparison proves only the
/// recorded bytes, not source state, identity authority, or restoration safety.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuarantinePayloadReceipt {
    pub backup_ref: Uuid,
    pub vault_identity: FileIdentity,
    pub payload_identity: FileIdentity,
    pub bytes: u64,
    pub payload_last_write: u64,
    pub sha256: [u8; 32],
    pub verified_at: TimestampMs,
    pub metadata: QuarantineMetadataStatus,
}
impl QuarantinePayloadReceipt {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.backup_ref.is_nil()
            || self.vault_identity.file_id == [0; 16]
            || self.payload_identity.file_id == [0; 16]
            || self.vault_identity == self.payload_identity
            || self.vault_identity.volume_serial != self.payload_identity.volume_serial
            || self.payload_last_write == 0
            || self.bytes > MAX_QUARANTINE_PAYLOAD_BYTES
        {
            return Err(DomainError::InvalidQuarantine);
        }
        Ok(())
    }
    pub fn validate_manifest(&self, manifest: &QuarantineManifest) -> Result<(), DomainError> {
        self.validate()?;
        if self.backup_ref != manifest.backup_ref
            || self.bytes != manifest.expected_bytes
            || self.verified_at < manifest.created_at
        {
            return Err(DomainError::InvalidQuarantine);
        }
        manifest.retention.expires_at(self.verified_at)?;
        Ok(())
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineSourceDisposition {
    /// No source-effect intent recorded by this quarantine workflow. Not a
    /// physical observation of continued existence or retention.
    NotAttempted,
    Unknown,
    Retained,
    Removed,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuarantineRecord {
    pub manifest: QuarantineManifest,
    pub revision: u32,
    pub status: QuarantineStatus,
    pub receipt: Option<QuarantinePayloadReceipt>,
    pub source: QuarantineSourceDisposition,
    pub restore_result: RestoreResult,
    pub updated_at: TimestampMs,
}
impl QuarantineRecord {
    /// Current v16 catalogue has no production restore/purge/source executor.
    pub fn validate(&self) -> Result<(), DomainError> {
        self.manifest.validate()?;
        if let Some(receipt) = &self.receipt {
            receipt.validate_manifest(&self.manifest)?;
        }
        if self.restore_result != RestoreResult::NotAttempted
            || self.updated_at < self.manifest.created_at
        {
            return Err(DomainError::InvalidQuarantine);
        }
        let valid = match self.status {
            QuarantineStatus::PendingVerification => {
                self.revision == 1
                    && self.receipt.is_none()
                    && self.source == QuarantineSourceDisposition::NotAttempted
                    && self.updated_at == self.manifest.created_at
            }
            QuarantineStatus::Verified => {
                self.revision == 2
                    && self
                        .receipt
                        .as_ref()
                        .is_some_and(|receipt| receipt.verified_at == self.updated_at)
                    && self.source == QuarantineSourceDisposition::NotAttempted
            }
            QuarantineStatus::NeedsReconciliation => {
                self.revision == 2 + u32::from(self.receipt.is_some())
                    && self
                        .receipt
                        .as_ref()
                        .is_none_or(|receipt| receipt.verified_at <= self.updated_at)
                    && self.source == QuarantineSourceDisposition::Unknown
            }
            QuarantineStatus::Restored | QuarantineStatus::Purged => false,
        };
        if !valid {
            return Err(DomainError::InvalidQuarantine);
        }
        Ok(())
    }
    pub fn expires_at(&self) -> Result<Option<TimestampMs>, DomainError> {
        match &self.receipt {
            Some(receipt) => self.manifest.retention.expires_at(receipt.verified_at),
            None => Ok(None),
        }
    }
    /// Read-only current assessment. Never writes journal state or adopts an orphan.
    pub fn assess_artifact(
        &self,
        observed: Option<QuarantineArtifactObservation>,
    ) -> QuarantineRecoveryAssessment {
        use QuarantineArtifactObservation as A;
        use QuarantineRecoveryAssessment as R;
        if matches!(
            self.status,
            QuarantineStatus::Restored | QuarantineStatus::Purged
        ) {
            return R::Historical;
        }
        if self.receipt.is_none() {
            return R::NoReceiptRecorded;
        }
        match observed {
            None => R::RecordedReceiptNotChecked,
            Some(A::PresentUnverified) => R::PayloadPresentUnverified,
            Some(A::BytesMatched) => R::RecordedBytesMatched,
            Some(A::Absent | A::IdentityMismatch | A::MetadataMismatch | A::DigestMismatch) => {
                R::BackupMissingOrChanged
            }
            Some(A::UnsafeOrUnavailable | A::Cancelled | A::Unsupported | A::Limit) => {
                R::Unavailable
            }
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineEventKind {
    IntentRecorded,
    ReceiptRecorded,
    NeedsReconciliation,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuarantineEvent {
    pub revision: u32,
    pub at: TimestampMs,
    pub kind: QuarantineEventKind,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum QuarantineVaultObservation {
    Qualified { identity: FileIdentity },
    Absent,
    UnsafeOrUnavailable,
    Cancelled,
    Unsupported,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuarantineArtifactObservation {
    PresentUnverified,
    BytesMatched,
    Absent,
    IdentityMismatch,
    MetadataMismatch,
    DigestMismatch,
    UnsafeOrUnavailable,
    Cancelled,
    Unsupported,
    Limit,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuarantineRecoveryAssessment {
    NoReceiptRecorded,
    RecordedReceiptNotChecked,
    PayloadPresentUnverified,
    RecordedBytesMatched,
    BackupMissingOrChanged,
    Unavailable,
    Historical,
}
