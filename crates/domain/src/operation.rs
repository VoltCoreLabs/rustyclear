use crate::{ApplicationId, DomainError, OperationId, Plan, PlanId, PlanRevision, TimestampMs};
use serde::{Deserialize, Serialize};
use std::{fmt, num::NonZeroU32};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationStatus {
    Pending,
    Preparing,
    Scanning,
    AwaitingConfirmation,
    BackingUp,
    Uninstalling,
    Cleaning,
    Verifying,
    Completed,
    PartiallyCompleted,
    Cancelled,
    Failed,
    RebootRequired,
}

impl OperationStatus {
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Completed | Self::PartiallyCompleted | Self::Cancelled | Self::Failed
        )
    }

    pub const fn permits(self, next: Self) -> bool {
        use OperationStatus::*;
        if self.is_terminal() {
            return false;
        }
        matches!(
            (self, next),
            (Pending, Preparing | Cancelled | Failed)
                | (
                    Preparing,
                    Scanning | AwaitingConfirmation | Cancelled | Failed
                )
                | (
                    Scanning,
                    AwaitingConfirmation | Verifying | PartiallyCompleted | Cancelled | Failed
                )
                | (
                    AwaitingConfirmation,
                    BackingUp | Uninstalling | Cleaning | Verifying | Cancelled | Failed
                )
                | (
                    BackingUp,
                    Uninstalling | Cleaning | Verifying | PartiallyCompleted | Cancelled | Failed
                )
                | (
                    Uninstalling,
                    Scanning
                        | AwaitingConfirmation
                        | BackingUp
                        | Cleaning
                        | Verifying
                        | PartiallyCompleted
                        | Cancelled
                        | Failed
                        | RebootRequired
                )
                | (
                    Cleaning,
                    Verifying | PartiallyCompleted | Cancelled | Failed | RebootRequired
                )
                | (
                    Verifying,
                    Completed | PartiallyCompleted | Cancelled | Failed | RebootRequired
                )
                | (RebootRequired, Verifying)
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "OperationWire")]
pub struct OperationHeader {
    id: OperationId,
    plan_id: PlanId,
    plan_revision: PlanRevision,
    application_id: ApplicationId,
    status: OperationStatus,
    created_at: TimestampMs,
    updated_at: TimestampMs,
}

#[derive(Deserialize)]
struct OperationWire {
    id: OperationId,
    plan_id: PlanId,
    plan_revision: PlanRevision,
    application_id: ApplicationId,
    status: OperationStatus,
    created_at: TimestampMs,
    updated_at: TimestampMs,
}

impl TryFrom<OperationWire> for OperationHeader {
    type Error = DomainError;

    fn try_from(wire: OperationWire) -> Result<Self, Self::Error> {
        let header = Self {
            id: wire.id,
            plan_id: wire.plan_id,
            plan_revision: wire.plan_revision,
            application_id: wire.application_id,
            status: wire.status,
            created_at: wire.created_at,
            updated_at: wire.updated_at,
        };
        header.validate()?;
        Ok(header)
    }
}

impl OperationHeader {
    pub fn new(id: OperationId, plan: &Plan, created_at: TimestampMs) -> Result<Self, DomainError> {
        plan.validate()?;
        if created_at < plan.created_at() || created_at >= plan.expires_at() {
            return Err(DomainError::InvalidTimestamp);
        }
        Ok(Self {
            id,
            plan_id: plan.id(),
            plan_revision: plan.revision(),
            application_id: plan.application_id(),
            status: OperationStatus::Pending,
            created_at,
            updated_at: created_at,
        })
    }

    pub const fn id(&self) -> OperationId {
        self.id
    }
    pub const fn plan_id(&self) -> PlanId {
        self.plan_id
    }
    pub const fn plan_revision(&self) -> PlanRevision {
        self.plan_revision
    }
    pub const fn application_id(&self) -> ApplicationId {
        self.application_id
    }
    pub const fn status(&self) -> OperationStatus {
        self.status
    }
    pub const fn created_at(&self) -> TimestampMs {
        self.created_at
    }
    pub const fn updated_at(&self) -> TimestampMs {
        self.updated_at
    }

    pub fn validate(&self) -> Result<(), DomainError> {
        if self.updated_at < self.created_at
            || (self.status == OperationStatus::Pending && self.updated_at != self.created_at)
        {
            return Err(DomainError::InvalidTimestamp);
        }
        Ok(())
    }

    pub fn transition(
        &mut self,
        next: OperationStatus,
        recorded_at: TimestampMs,
    ) -> Result<(), DomainError> {
        if !self.status.permits(next) {
            return Err(DomainError::InvalidTransition);
        }
        if recorded_at < self.updated_at {
            return Err(DomainError::InvalidTimestamp);
        }
        self.status = next;
        self.updated_at = recorded_at;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct StepKey {
    pub operation_id: OperationId,
    pub step_index: u32,
    pub attempt: NonZeroU32,
}

impl StepKey {
    pub fn validate(&self) -> Result<(), DomainError> {
        // The F02 journal supports the first intent only, not automatic retry/replay.
        if self.attempt.get() != 1 {
            return Err(DomainError::InvalidStep);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepIntent {
    pub key: StepKey,
    pub recorded_at: TimestampMs,
}

impl StepIntent {
    pub fn validate(&self) -> Result<(), DomainError> {
        self.key.validate()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeErrorCode {
    Win32(u32),
    HResult(i32),
}

impl NativeErrorCode {
    /// This is a raw numeric observation type, not a claim that every
    /// possible value is a failure. For new failure records, reject Win32
    /// success (0), successful reboot/restart statuses (1641/3010/3011), and
    /// success HRESULTs. Other numeric Win32 statuses still require the
    /// caller's actual API/result context; a nonzero value is not proof of
    /// failure by itself. Legacy observations remain unchanged.
    pub const fn indicates_failure(self) -> bool {
        match self {
            Self::Win32(code) => !matches!(code, 0 | 1641 | 3010 | 3011),
            Self::HResult(code) => code < 0,
        }
    }
}
impl fmt::Display for NativeErrorCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Intentionally no system FormatMessage/localized external text.
        match *self {
            Self::Win32(code) => write!(formatter, "Win32 {code}"),
            Self::HResult(code) => write!(formatter, "HRESULT 0x{:08X}", code as u32),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureKind {
    AccessDenied,
    NotFound,
    IdentityChanged,
    Protection,
    Cancelled,
    Unsupported,
    Native,
    Io,
    Validation,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureStage {
    Pending,
    Preparing,
    Scanning,
    AwaitingConfirmation,
    BackingUp,
    Uninstalling,
    Cleaning,
    Verifying,
    Recovery,
}

impl FailureStage {
    /// The exact active phase, never a guess from an operation's final status.
    /// Recovery is a distinct future workflow, not an alias for reboot.
    pub const fn from_phase(status: OperationStatus) -> Option<Self> {
        use OperationStatus as S;
        match status {
            S::Pending => Some(Self::Pending),
            S::Preparing => Some(Self::Preparing),
            S::Scanning => Some(Self::Scanning),
            S::AwaitingConfirmation => Some(Self::AwaitingConfirmation),
            S::BackingUp => Some(Self::BackingUp),
            S::Uninstalling => Some(Self::Uninstalling),
            S::Cleaning => Some(Self::Cleaning),
            S::Verifying => Some(Self::Verifying),
            S::Completed | S::PartiallyCompleted | S::Cancelled | S::Failed | S::RebootRequired => {
                None
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationFailure {
    pub kind: FailureKind,
    pub code: Option<NativeErrorCode>,
    pub stage: FailureStage,
}

impl OperationFailure {
    /// For new evidence only, compare the stage against the actual active
    /// operation phase. Legacy step outcomes retain their original typed data;
    /// missing historical phase cannot be reconstructed from current status.
    pub fn validate_for_stage(&self, phase: OperationStatus) -> Result<(), DomainError> {
        if FailureStage::from_phase(phase) != Some(self.stage)
            || self.code.is_some_and(|code| !code.indicates_failure())
        {
            return Err(DomainError::InvalidOperationFailure);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KnownChange {
    Changed,
    Unchanged,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActualChange {
    Changed,
    Unchanged,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SkipReason {
    NotApplicable,
    Protected,
    NotConfirmed,
    PreconditionsChanged,
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepDisposition {
    Completed {
        change: KnownChange,
    },
    Skipped {
        reason: SkipReason,
    },
    Failed {
        failure: OperationFailure,
        change: ActualChange,
    },
    Cancelled {
        change: ActualChange,
    },
    RebootRequired {
        change: ActualChange,
    },
    Uncertain {
        failure: OperationFailure,
    },
}

impl StepDisposition {
    /// Exactly the recorded typed failure, never an inferred error for a
    /// skipped, cancelled, or reboot-required result.
    pub const fn failure(self) -> Option<OperationFailure> {
        match self {
            Self::Failed { failure, .. } | Self::Uncertain { failure } => Some(failure),
            _ => None,
        }
    }

    /// An uncertain result requires verification, not a retry.
    pub const fn requires_reconciliation(self) -> bool {
        matches!(
            self,
            Self::Uncertain { .. }
                | Self::Failed {
                    change: ActualChange::Unknown,
                    ..
                }
                | Self::Cancelled {
                    change: ActualChange::Unknown
                }
                | Self::RebootRequired { .. }
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepOutcome {
    pub key: StepKey,
    pub recorded_at: TimestampMs,
    pub disposition: StepDisposition,
}

impl StepOutcome {
    pub fn validate_against(&self, intent: &StepIntent) -> Result<(), DomainError> {
        intent.validate()?;
        if self.key != intent.key || self.recorded_at < intent.recorded_at {
            return Err(DomainError::InvalidStep);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ApplicationScope, PlanAction, PlanMode, PlanStep, PlanTarget};

    #[test]
    fn plan_and_journal_fail_closed_on_invalid_transitions_and_outcomes() {
        let time = |value| TimestampMs::new(value).expect("time");
        let app = ApplicationId::new();
        let mut step = PlanStep {
            index: 0,
            action: PlanAction::Review,
            target: PlanTarget::Application(app),
            preconditions: vec![],
        };
        let build = |step| {
            Plan::new(
                PlanId::new(),
                PlanRevision::new(1).expect("revision"),
                app,
                ApplicationScope::Machine,
                PlanMode::DryRun,
                time(1),
                time(10),
                vec![step],
            )
        };
        let plan = build(step.clone()).expect("plan");
        step.action = PlanAction::Uninstall;
        assert!(build(step).is_err());
        let mut operation =
            OperationHeader::new(OperationId::new(), &plan, time(2)).expect("operation");
        assert!(
            operation
                .transition(OperationStatus::Completed, time(3))
                .is_err()
        );
        operation
            .transition(OperationStatus::Preparing, time(3))
            .expect("preparing");
        assert!(
            operation
                .transition(OperationStatus::Scanning, time(2))
                .is_err()
        );
        let key = StepKey {
            operation_id: operation.id(),
            step_index: 0,
            attempt: NonZeroU32::MIN,
        };
        let intent = StepIntent {
            key,
            recorded_at: time(4),
        };
        let mut outcome = StepOutcome {
            key,
            recorded_at: time(3),
            disposition: StepDisposition::Completed {
                change: KnownChange::Unchanged,
            },
        };
        assert!(outcome.validate_against(&intent).is_err());
        outcome.recorded_at = time(5);
        assert!(outcome.validate_against(&intent).is_ok());
        assert!(!OperationStatus::RebootRequired.permits(OperationStatus::Cleaning));
        assert!(OperationStatus::RebootRequired.permits(OperationStatus::Verifying));
    }
}
