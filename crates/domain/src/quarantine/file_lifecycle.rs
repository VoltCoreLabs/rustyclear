//! Historical file-copy evidence. This slice has no production effect adapter
//! or restore authority; the original is never removed or replaced.
use super::{QuarantinePayloadKind, QuarantineRecord, QuarantineStatus};
use crate::{DomainError, FileIdentity, ObjectLocation, TimestampMs};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuarantineFileSourceSample {
    pub identity: FileIdentity,
    pub bytes: u64,
    pub last_write: u64,
    pub sha256: [u8; 32],
    pub observed_at: TimestampMs,
}

/// The first controlled copy-only fixture supports a distinct new fixture
/// leaf, never the original location or any caller-supplied path.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineRestoreCopyDestination {
    SeparateFixtureLeaf,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuarantineRestoreCopyIntent {
    pub id: Uuid,
    pub backup_ref: Uuid,
    pub destination: QuarantineRestoreCopyDestination,
    pub recorded_at: TimestampMs,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum QuarantineRestoreCopyDisposition {
    VerifiedNewCopy {
        identity: FileIdentity,
        bytes: u64,
        last_write: u64,
        sha256: [u8; 32],
        verified_at: TimestampMs,
    },
    SkippedConflict,
    Uncertain,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuarantineRestoreCopyOutcome {
    pub intent_id: Uuid,
    pub backup_ref: Uuid,
    pub recorded_at: TimestampMs,
    pub disposition: QuarantineRestoreCopyDisposition,
}

#[derive(Clone, PartialEq, Eq)]
pub struct QuarantineFileLifecycle {
    /// A historical exact observation after copy verification, not the current
    /// original's presence or a source-effect intent/outcome.
    pub source: QuarantineFileSourceSample,
    pub source_recorded_at: TimestampMs,
    pub restore_intent: Option<QuarantineRestoreCopyIntent>,
    pub restore_outcome: Option<QuarantineRestoreCopyOutcome>,
}

impl QuarantineFileLifecycle {
    pub fn latest_recorded_at(&self) -> TimestampMs {
        self.restore_outcome
            .as_ref()
            .map(|outcome| outcome.recorded_at)
            .or_else(|| {
                self.restore_intent
                    .as_ref()
                    .map(|intent| intent.recorded_at)
            })
            .unwrap_or(self.source_recorded_at)
    }

    pub fn restore_unresolved(&self) -> bool {
        self.restore_intent.is_some()
            && self.restore_outcome.as_ref().is_none_or(|outcome| {
                matches!(
                    outcome.disposition,
                    QuarantineRestoreCopyDisposition::Uncertain
                )
            })
    }

    /// The Store independently validates the actual completed BackUp audit
    /// outcome and chronology before accepting a persisted sample.
    pub fn validate_against(&self, record: &QuarantineRecord) -> Result<(), DomainError> {
        record.validate()?;
        let Some(receipt) = &record.receipt else {
            return Err(DomainError::InvalidQuarantine);
        };
        let ObjectLocation::File {
            identity: Some(original),
            ..
        } = &record.manifest.original.location
        else {
            return Err(DomainError::InvalidQuarantine);
        };
        let source = &self.source;
        if record.status != QuarantineStatus::Verified
            || record.manifest.kind != QuarantinePayloadKind::File
            || source.identity != *original
            || source.identity == receipt.payload_identity
            || source.identity == receipt.vault_identity
            || source.identity.volume_serial != receipt.vault_identity.volume_serial
            || source.last_write == 0
            || source.bytes != receipt.bytes
            || source.sha256 != receipt.sha256
            || record
                .manifest
                .original
                .snapshot
                .content_sha256
                .is_some_and(|expected| source.sha256 != expected)
            || source.observed_at < record.manifest.original.snapshot.observed_at
            || source.observed_at < receipt.verified_at
            || self.source_recorded_at < source.observed_at
        {
            return Err(DomainError::InvalidQuarantine);
        }
        let Some(intent) = &self.restore_intent else {
            return if self.restore_outcome.is_none() {
                Ok(())
            } else {
                Err(DomainError::InvalidQuarantine)
            };
        };
        if intent.id.is_nil()
            || intent.id == receipt.backup_ref
            || intent.backup_ref != receipt.backup_ref
            || intent.recorded_at < self.source_recorded_at
        {
            return Err(DomainError::InvalidQuarantine);
        }
        if let Some(outcome) = &self.restore_outcome {
            if outcome.intent_id != intent.id
                || outcome.backup_ref != intent.backup_ref
                || outcome.recorded_at < intent.recorded_at
            {
                return Err(DomainError::InvalidQuarantine);
            }
            if let QuarantineRestoreCopyDisposition::VerifiedNewCopy {
                identity,
                bytes,
                last_write,
                sha256,
                verified_at,
            } = &outcome.disposition
                && (identity.file_id == [0; 16]
                    || *identity == source.identity
                    || *identity == receipt.vault_identity
                    || *identity == receipt.payload_identity
                    || identity.volume_serial != source.identity.volume_serial
                    || *bytes != receipt.bytes
                    || *last_write == 0
                    || *sha256 != receipt.sha256
                    || *verified_at < intent.recorded_at
                    || *verified_at > outcome.recorded_at)
            {
                return Err(DomainError::InvalidQuarantine);
            }
        }
        Ok(())
    }
}
