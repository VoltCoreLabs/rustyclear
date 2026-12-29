//! Historical registry-value copy fixture evidence. A native private
//! application hive is not evidence of live HKCU/HKLM/view restoration.
use super::{QuarantinePayloadKind, QuarantineRecord, QuarantineStatus};
use crate::{
    DomainError, ObjectLocation, RegistryHive, RegistryValueName, RegistryView, TimestampMs,
    WindowsText,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const MAX_QUARANTINE_REGISTRY_VALUE_BYTES: u64 = 64 * 1024;
const MAX_FIXTURE_NAME_UNITS: usize = 1024;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuarantineRegistrySourceSample {
    pub hive: RegistryHive,
    pub view: RegistryView,
    pub key: WindowsText,
    pub value: RegistryValueName,
    pub value_type: u32,
    pub bytes: u64,
    pub sha256: [u8; 32],
    pub observed_at: TimestampMs,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineRestoreRegistryDestination {
    SeparateFixtureSubkey,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuarantineRestoreRegistryIntent {
    pub id: Uuid,
    pub backup_ref: Uuid,
    pub destination: QuarantineRestoreRegistryDestination,
    pub recorded_at: TimestampMs,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum QuarantineRestoreRegistryDisposition {
    VerifiedNewValue {
        value: RegistryValueName,
        value_type: u32,
        bytes: u64,
        sha256: [u8; 32],
        verified_at: TimestampMs,
    },
    SkippedConflict,
    Uncertain,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuarantineRestoreRegistryOutcome {
    pub intent_id: Uuid,
    pub backup_ref: Uuid,
    pub recorded_at: TimestampMs,
    pub disposition: QuarantineRestoreRegistryDisposition,
}

#[derive(Clone, PartialEq, Eq)]
pub struct QuarantineRegistryLifecycle {
    pub source: QuarantineRegistrySourceSample,
    pub source_recorded_at: TimestampMs,
    pub restore_intent: Option<QuarantineRestoreRegistryIntent>,
    pub restore_outcome: Option<QuarantineRestoreRegistryOutcome>,
}

impl QuarantineRegistryLifecycle {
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
                    QuarantineRestoreRegistryDisposition::Uncertain
                )
            })
    }
    /// No registry reads or action authority. Store independently checks the
    /// actual completed BackUp outcome in this synthetic lifecycle.
    pub fn validate_against(&self, record: &QuarantineRecord) -> Result<(), DomainError> {
        record.validate()?;
        let Some(receipt) = &record.receipt else {
            return Err(DomainError::InvalidQuarantine);
        };
        let ObjectLocation::RegistryValue {
            hive,
            view,
            key,
            value,
            value_type,
        } = &record.manifest.original.location
        else {
            return Err(DomainError::InvalidQuarantine);
        };
        let source = &self.source;
        if record.status != QuarantineStatus::Verified
            || record.manifest.kind != QuarantinePayloadKind::RegistryValue
            || &source.hive != hive
            || source.view != *view
            || &source.key != key
            || &source.value != value
            || source.value_type != *value_type
            || source.key.as_wide().len() > MAX_FIXTURE_NAME_UNITS
            || matches!(&source.value, RegistryValueName::Named(name) if name.as_wide().len() > MAX_FIXTURE_NAME_UNITS)
            || source.bytes > MAX_QUARANTINE_REGISTRY_VALUE_BYTES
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
            if let QuarantineRestoreRegistryDisposition::VerifiedNewValue {
                value,
                value_type,
                bytes,
                sha256,
                verified_at,
            } = &outcome.disposition
                && (value != &source.value
                    || *value_type != source.value_type
                    || *bytes != source.bytes
                    || *sha256 != source.sha256
                    || *verified_at < intent.recorded_at
                    || *verified_at > outcome.recorded_at)
            {
                return Err(DomainError::InvalidQuarantine);
            }
        }
        Ok(())
    }
}
