//! Typed audit evidence for the existing operation journal. These are records
//! of what was actually observed/committed, never an executor or authorization.
//! In particular, legacy numeric events with absent detail are kept unknown.
use crate::{
    DomainError, OperationFailure, OperationId, OperationStatus, StepIntent, StepOutcome,
    TimestampMs,
};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Actual positive SQLite journal sequence, never synthesized from a timestamp.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "i64", into = "i64")]
pub struct AuditSequence(i64);
impl AuditSequence {
    pub fn new(value: i64) -> Result<Self, DomainError> {
        value.try_into()
    }
    pub const fn get(self) -> i64 {
        self.0
    }
}
impl TryFrom<i64> for AuditSequence {
    type Error = DomainError;
    fn try_from(value: i64) -> Result<Self, Self::Error> {
        if value <= 0 {
            Err(DomainError::InvalidAudit)
        } else {
            Ok(Self(value))
        }
    }
}
impl From<AuditSequence> for i64 {
    fn from(value: AuditSequence) -> Self {
        value.0
    }
}
impl fmt::Display for AuditSequence {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

/// Evidence for one legal, actual phase transition. The previous status is
/// the status before this transition, not inferred from a later header.
/// A missing failure means not recorded, even on a failed/partial transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "PhaseTransitionWire")]
pub struct OperationPhaseTransition {
    pub previous: OperationStatus,
    pub next: OperationStatus,
    pub recorded_at: TimestampMs,
    pub failure: Option<OperationFailure>,
}
#[derive(Deserialize)]
struct PhaseTransitionWire {
    previous: OperationStatus,
    next: OperationStatus,
    recorded_at: TimestampMs,
    failure: Option<OperationFailure>,
}
impl TryFrom<PhaseTransitionWire> for OperationPhaseTransition {
    type Error = DomainError;
    fn try_from(value: PhaseTransitionWire) -> Result<Self, Self::Error> {
        Self::new(value.previous, value.next, value.recorded_at, value.failure)
    }
}
impl OperationPhaseTransition {
    pub fn new(
        previous: OperationStatus,
        next: OperationStatus,
        recorded_at: TimestampMs,
        failure: Option<OperationFailure>,
    ) -> Result<Self, DomainError> {
        let transition = Self {
            previous,
            next,
            recorded_at,
            failure,
        };
        transition.validate()?;
        Ok(transition)
    }
    /// Cross-row chronology (comparison with the actual prior header and
    /// preceding journal rows) is the journal's responsibility.
    pub fn validate(&self) -> Result<(), DomainError> {
        if !self.previous.permits(self.next) {
            return Err(DomainError::InvalidTransition);
        }
        if let Some(failure) = self.failure {
            if !matches!(
                self.next,
                OperationStatus::Failed
                    | OperationStatus::PartiallyCompleted
                    | OperationStatus::Cancelled
            ) {
                return Err(DomainError::InvalidOperationFailure);
            }
            failure.validate_for_stage(self.previous)?;
        }
        Ok(())
    }
}

/// A typed projection of an actual durable audit event. The legacy markers
/// are explicitly unknown details, not synthetic transitions or outcomes.
/// They must only be emitted by storage for rows predating typed audit details.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationAuditEvent {
    OperationStarted,
    StepIntentRecorded(StepIntent),
    StepOutcomeRecorded(StepOutcome),
    PhaseTransition(OperationPhaseTransition),
    LegacyPhaseTransition,
    LegacyStepOutcomeMissing { step_index: u32 },
}

/// Exact sequence, operation identity and recorded time accompany each event.
/// Storage must additionally verify the referenced operation/intent/outcome,
/// audit order, migration watermark and phase chronology transactionally.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "AuditEntryWire")]
pub struct OperationAuditEntry {
    pub sequence: AuditSequence,
    pub operation_id: OperationId,
    pub recorded_at: TimestampMs,
    pub event: OperationAuditEvent,
}
#[derive(Deserialize)]
struct AuditEntryWire {
    sequence: AuditSequence,
    operation_id: OperationId,
    recorded_at: TimestampMs,
    event: OperationAuditEvent,
}
impl TryFrom<AuditEntryWire> for OperationAuditEntry {
    type Error = DomainError;
    fn try_from(value: AuditEntryWire) -> Result<Self, Self::Error> {
        Self::new(
            value.sequence,
            value.operation_id,
            value.recorded_at,
            value.event,
        )
    }
}
impl OperationAuditEntry {
    pub fn new(
        sequence: AuditSequence,
        operation_id: OperationId,
        recorded_at: TimestampMs,
        event: OperationAuditEvent,
    ) -> Result<Self, DomainError> {
        let entry = Self {
            sequence,
            operation_id,
            recorded_at,
            event,
        };
        entry.validate()?;
        Ok(entry)
    }
    pub fn validate(&self) -> Result<(), DomainError> {
        match &self.event {
            OperationAuditEvent::OperationStarted
            | OperationAuditEvent::LegacyPhaseTransition
            | OperationAuditEvent::LegacyStepOutcomeMissing { .. } => {}
            OperationAuditEvent::StepIntentRecorded(intent) => {
                intent.validate()?;
                if intent.key.operation_id != self.operation_id
                    || intent.recorded_at != self.recorded_at
                {
                    return Err(DomainError::InvalidAudit);
                }
            }
            OperationAuditEvent::StepOutcomeRecorded(outcome) => {
                // The actual intent row is checked by storage; legacy failure
                // values are preserved rather than guessing their original phase.
                outcome.key.validate()?;
                if outcome.key.operation_id != self.operation_id
                    || outcome.recorded_at != self.recorded_at
                {
                    return Err(DomainError::InvalidAudit);
                }
            }
            OperationAuditEvent::PhaseTransition(transition) => {
                transition.validate()?;
                if transition.recorded_at != self.recorded_at {
                    return Err(DomainError::InvalidAudit);
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ActualChange, FailureKind, FailureStage, NativeErrorCode, StepDisposition, StepKey,
    };
    use std::num::NonZeroU32;
    fn time(value: i64) -> TimestampMs {
        TimestampMs::new(value).expect("fixture timestamp")
    }
    #[test]
    fn exact_phase_failure_not_inferred_or_attached_to_success() {
        use OperationStatus as S;
        let failure = OperationFailure {
            kind: FailureKind::AccessDenied,
            code: Some(NativeErrorCode::HResult(0x80070005u32 as i32)),
            stage: FailureStage::AwaitingConfirmation,
        };
        let transition = OperationPhaseTransition::new(
            S::AwaitingConfirmation,
            S::Failed,
            time(8),
            Some(failure),
        )
        .expect("exact recorded phase failure");
        assert_eq!(transition.failure, Some(failure));
        assert_eq!(
            failure.code.expect("fixture code").to_string(),
            "HRESULT 0x80070005"
        );
        assert_eq!(NativeErrorCode::Win32(5).to_string(), "Win32 5");
        for success in [0, 1641, 3010, 3011] {
            let invalid = OperationFailure {
                code: Some(NativeErrorCode::Win32(success)),
                ..failure
            };
            assert!(
                OperationPhaseTransition::new(
                    S::AwaitingConfirmation,
                    S::Failed,
                    time(8),
                    Some(invalid)
                )
                .is_err()
            );
        }
        assert!(
            OperationPhaseTransition::new(S::AwaitingConfirmation, S::Failed, time(8), None)
                .unwrap()
                .failure
                .is_none()
        );
        for invalid in [
            OperationFailure {
                stage: FailureStage::Preparing,
                ..failure
            },
            OperationFailure {
                code: Some(NativeErrorCode::Win32(0)),
                ..failure
            },
            OperationFailure {
                code: Some(NativeErrorCode::HResult(1)),
                ..failure
            },
        ] {
            assert!(
                OperationPhaseTransition::new(
                    S::AwaitingConfirmation,
                    S::Failed,
                    time(8),
                    Some(invalid)
                )
                .is_err()
            );
        }
        assert!(
            OperationPhaseTransition::new(
                S::AwaitingConfirmation,
                S::Verifying,
                time(8),
                Some(failure)
            )
            .is_err()
        );
        assert!(OperationPhaseTransition::new(S::Completed, S::Preparing, time(8), None).is_err());
        assert!(
            OperationPhaseTransition::new(S::RebootRequired, S::Verifying, time(8), None).is_ok()
        );
    }
    #[test]
    fn actual_audit_sequence_identity_time_and_legacy_unknown() {
        let operation = OperationId::new();
        let wrong = OperationId::new();
        assert!(AuditSequence::new(0).is_err());
        assert!(AuditSequence::new(-1).is_err());
        let sequence = AuditSequence::new(16).unwrap();
        let key = StepKey {
            operation_id: operation,
            step_index: 1,
            attempt: NonZeroU32::MIN,
        };
        let intent = StepIntent {
            key,
            recorded_at: time(4),
        };
        let outcome = StepOutcome {
            key,
            recorded_at: time(5),
            disposition: StepDisposition::RebootRequired {
                change: ActualChange::Unknown,
            },
        };
        assert!(outcome.disposition.requires_reconciliation());
        assert!(outcome.disposition.failure().is_none());
        assert!(
            OperationAuditEntry::new(
                sequence,
                operation,
                time(4),
                OperationAuditEvent::StepIntentRecorded(intent.clone())
            )
            .is_ok()
        );
        assert!(
            OperationAuditEntry::new(
                sequence,
                wrong,
                time(4),
                OperationAuditEvent::StepIntentRecorded(intent)
            )
            .is_err()
        );
        assert!(
            OperationAuditEntry::new(
                sequence,
                operation,
                time(4),
                OperationAuditEvent::StepOutcomeRecorded(outcome.clone())
            )
            .is_err()
        );
        let entry = OperationAuditEntry::new(
            sequence,
            operation,
            time(5),
            OperationAuditEvent::StepOutcomeRecorded(outcome.clone()),
        )
        .unwrap();
        assert_eq!(
            entry.event,
            OperationAuditEvent::StepOutcomeRecorded(outcome)
        );
        let phase = OperationPhaseTransition::new(
            OperationStatus::Uninstalling,
            OperationStatus::RebootRequired,
            time(6),
            None,
        )
        .unwrap();
        assert!(
            OperationAuditEntry::new(
                sequence,
                operation,
                time(5),
                OperationAuditEvent::PhaseTransition(phase)
            )
            .is_err()
        );
        assert!(
            OperationAuditEntry::new(
                sequence,
                operation,
                time(6),
                OperationAuditEvent::PhaseTransition(phase)
            )
            .is_ok()
        );
        let old = OperationAuditEntry::new(
            sequence,
            operation,
            time(3),
            OperationAuditEvent::LegacyPhaseTransition,
        )
        .unwrap();
        assert_eq!(old.event, OperationAuditEvent::LegacyPhaseTransition);
        let old = OperationAuditEntry::new(
            sequence,
            operation,
            time(5),
            OperationAuditEvent::LegacyStepOutcomeMissing { step_index: 1 },
        )
        .unwrap();
        assert_eq!(
            old.event,
            OperationAuditEvent::LegacyStepOutcomeMissing { step_index: 1 }
        );
    }
}
