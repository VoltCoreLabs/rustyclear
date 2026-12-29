use crate::{DomainError, ObjectRef, OperationId, QuarantineId, TimestampMs};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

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
