//! Narrow standard-provider review and durable observations. Records describe
//! the one attempted provider, never authority or proof of whole-app removal.
use crate::{
    ActualChange, DomainError, EvidenceScanId, FailureKind, FailureStage, KnownChange,
    NativeErrorCode, ObjectId, OperationFailure, OperationStatus, PlanId, PlanRevision, SkipReason,
    StepDisposition, StepKey, TimestampMs,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StandardPreparationStatus {
    VerifiedImage,
    Ineligible,
    Changed,
    OwnerChanged,
    Unavailable,
    Unsupported,
    Cancelled,
    Limit,
    SignatureUnavailable,
    UnsafeToken,
    InvalidMetadata,
}

#[derive(Clone, PartialEq, Eq)]
pub struct StandardImageObservation {
    pub matched_object: ObjectId,
    pub endpoint: String,
    pub signer: String,
    pub started_at: TimestampMs,
    pub finished_at: TimestampMs,
}
/// Exact safe display only. Do not truncate or replace invalid characters,
/// or publish an owner SID embedded in a displayed string.
pub fn standard_review_label_safe(text: &str, max_units: usize) -> bool {
    !text.is_empty()
        && !text.trim().is_empty()
        && text.encode_utf16().count() <= max_units
        && !text.to_ascii_lowercase().contains("s-1-")
        && text.chars().all(|c| {
            !c.is_control()
                && !matches!(c,'\u{061c}'|'\u{200e}'|'\u{200f}'|'\u{2028}'..='\u{202e}'|'\u{2066}'..='\u{2069}')
        })
}

impl StandardImageObservation {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.finished_at < self.started_at
            || !standard_review_label_safe(&self.endpoint, 4096)
            || !standard_review_label_safe(&self.signer, 1024)
        {
            return Err(DomainError::InvalidMetadata);
        }
        Ok(())
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct StandardProviderReview {
    pub status: StandardPreparationStatus,
    pub image: Option<StandardImageObservation>,
}
impl StandardProviderReview {
    pub fn validate(&self) -> Result<(), DomainError> {
        match (self.status, &self.image) {
            (StandardPreparationStatus::VerifiedImage, Some(image)) => image.validate(),
            (StandardPreparationStatus::VerifiedImage, None) | (_, Some(_)) => {
                Err(DomainError::InvalidMetadata)
            }
            (_, None) => Ok(()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StandardPrelaunchBlocker {
    Cancelled,
    Changed,
    Unqualified,
    UnsafeToken,
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StandardUncertainReason {
    ResumeUncertain,
    SuspendedStopUncertain,
    WaitFailed,
    WaitLimit,
    WaitCancelled,
    ExitUnavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum StandardProcessOutcome {
    NotAttempted(StandardPrelaunchBlocker),
    CreateFailed(NativeErrorCode),
    /// A process was created suspended and stopped before the first resume.
    /// This does not prove that no external change happened.
    StoppedBeforeResume(StandardPrelaunchBlocker),
    Exited {
        code: u32,
    },
    Uncertain {
        reason: StandardUncertainReason,
        error: Option<NativeErrorCode>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StandardRegistrationState {
    NotChecked,
    Present,
    /// Exact selected registration absent in repeated qualified own-key checks.
    /// This is not a statement about other registrations, files or the app.
    Absent,
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StandardExecutionObservation {
    pub process: StandardProcessOutcome,
    pub registration: StandardRegistrationState,
    pub started_at: Option<TimestampMs>,
    pub finished_at: Option<TimestampMs>,
}

impl StandardExecutionObservation {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.finished_at.is_some() && self.started_at.is_none()
            || matches!((self.started_at,self.finished_at),(Some(a),Some(b)) if a>b)
            || (self.registration != StandardRegistrationState::NotChecked
                && !matches!(self.process, StandardProcessOutcome::Exited { .. }))
            || matches!(self.process,StandardProcessOutcome::CreateFailed(code) if !code.indicates_failure())
            || matches!(self.process,StandardProcessOutcome::Uncertain{error:Some(code),..} if !code.indicates_failure())
        {
            return Err(DomainError::InvalidMetadata);
        }
        Ok(())
    }

    /// The outcome covers this provider attempt only. The existing journal
    /// leaves uncertain results in Uninstalling with reconciliation required.
    pub fn journal_disposition(&self) -> Result<StepDisposition, DomainError> {
        self.validate()?;
        use StandardProcessOutcome as P;
        let failure = |kind, code| OperationFailure {
            kind,
            code,
            stage: FailureStage::Uninstalling,
        };
        Ok(match self.process {
            P::NotAttempted(StandardPrelaunchBlocker::Cancelled) => StepDisposition::Cancelled {
                change: ActualChange::Unchanged,
            },
            P::NotAttempted(reason) => StepDisposition::Skipped {
                reason: match reason {
                    StandardPrelaunchBlocker::Changed => SkipReason::PreconditionsChanged,
                    StandardPrelaunchBlocker::Unqualified
                    | StandardPrelaunchBlocker::UnsafeToken => SkipReason::Protected,
                    _ => SkipReason::NotApplicable,
                },
            },
            P::CreateFailed(error) => StepDisposition::Failed {
                failure: failure(FailureKind::Native, Some(error)),
                change: ActualChange::Unchanged,
            },
            P::Exited { code: 0 } if self.registration == StandardRegistrationState::Absent => {
                StepDisposition::Completed {
                    change: KnownChange::Changed,
                }
            }
            P::Uncertain { error, .. } => StepDisposition::Uncertain {
                failure: failure(FailureKind::Unknown, error),
            },
            P::Exited { .. } | P::StoppedBeforeResume(_) => StepDisposition::Uncertain {
                failure: failure(FailureKind::Unknown, None),
            },
        })
    }

    pub fn final_status(&self) -> Result<OperationStatus, DomainError> {
        Ok(match self.journal_disposition()? {
            StepDisposition::Completed { .. } => OperationStatus::PartiallyCompleted,
            StepDisposition::Cancelled { .. } => OperationStatus::Cancelled,
            StepDisposition::Skipped { .. } | StepDisposition::Failed { .. } => {
                OperationStatus::Failed
            }
            // No invented terminal or retry state.
            _ => OperationStatus::Uninstalling,
        })
    }
}

/// No signer strings, path/command, raw SID, certificate/image hash or actual
/// execution capability is durable. The references bind existing graph data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StandardAttemptOrigin {
    pub key: StepKey,
    pub review_plan_id: PlanId,
    pub review_revision: PlanRevision,
    pub graph_id: EvidenceScanId,
    pub matched_object: ObjectId,
    pub proof_at: TimestampMs,
    pub confirmed_at: TimestampMs,
}
impl StandardAttemptOrigin {
    pub fn validate(&self) -> Result<(), DomainError> {
        self.key.validate()?;
        if self.key.step_index != 0 || self.proof_at > self.confirmed_at {
            return Err(DomainError::InvalidMetadata);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StandardAttemptRecord {
    pub origin: StandardAttemptOrigin,
    pub observation: Option<StandardExecutionObservation>,
    pub reconciliation_required: bool,
}
