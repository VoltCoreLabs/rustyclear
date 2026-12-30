//! Exact selected current-user deployment observations. Neither a sampled
//! relation set nor a durable record is a permission or a removal guarantee.
use crate::{
    ActualChange, ApplicationId, DomainError, FailureKind, FailureStage, KnownChange,
    MAX_PACKAGE_DEPENDENCY_ROWS, NativeErrorCode, OperationFailure, OperationStatus,
    PackageArchitecture, PackageDependencyTarget, PackageIdentity, PackageLocationStatus,
    PackageMetadata, PackageSignatureKind, PackageVersion, PlanId, PlanRevision, SkipReason,
    StepDisposition, StepKey, TimestampMs, UserSid,
};
use serde::{Deserialize, Serialize};

pub fn package_removal_store_family(identity: &PackageIdentity) -> bool {
    identity
        .family_name
        .eq_ignore_ascii_case("Microsoft.WindowsStore_8wekyb3d8bbwe")
}
pub fn package_removal_saved_eligible(metadata: &PackageMetadata) -> bool {
    metadata.validate().is_ok()
        && [
            &metadata.identity.name,
            &metadata.identity.full_name,
            &metadata.identity.family_name,
        ]
        .into_iter()
        .all(|text| !text.to_ascii_lowercase().contains("s-1-"))
        && !package_removal_store_family(&metadata.identity)
        && metadata.identity.full_name.split('_').nth(3) == Some("")
        && metadata.version.is_some()
        && metadata.architecture != PackageArchitecture::Unknown
        && [
            metadata.framework,
            metadata.resource,
            metadata.bundle,
            metadata.optional,
            metadata.development,
        ]
        .into_iter()
        .all(|value| value == Some(false))
        && metadata.status_ok == Some(true)
        && matches!(
            metadata.signature,
            PackageSignatureKind::Store | PackageSignatureKind::Enterprise
        )
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageRemovalFacts {
    pub version: Option<PackageVersion>,
    pub architecture: PackageArchitecture,
    pub framework: Option<bool>,
    pub resource: Option<bool>,
    pub bundle: Option<bool>,
    pub optional: Option<bool>,
    pub development: Option<bool>,
    pub stub: Option<bool>,
    pub partially_staged: Option<bool>,
    pub deployment_in_progress: Option<bool>,
    pub servicing: Option<bool>,
    pub status_ok: Option<bool>,
    pub signature: PackageSignatureKind,
}
impl PackageRemovalFacts {
    pub fn eligible_for(&self, identity: &PackageIdentity) -> bool {
        package_removal_saved_eligible(&PackageMetadata {
            identity: identity.clone(),
            version: self.version,
            architecture: self.architecture,
            publisher: None,
            framework: self.framework,
            resource: self.resource,
            bundle: self.bundle,
            optional: self.optional,
            development: self.development,
            signature: self.signature,
            status_ok: self.status_ok,
            location: PackageLocationStatus::NotRequested,
        }) && [
            self.stub,
            self.partially_staged,
            self.deployment_in_progress,
            self.servicing,
        ]
        .into_iter()
        .all(|flag| flag == Some(false))
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageRemovalRegistration {
    #[default]
    NotChecked,
    ExactPresent,
    ExactAbsent,
    Unavailable,
    Changed,
}
#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageRemovalSample {
    pub registration: PackageRemovalRegistration,
    pub facts: Option<PackageRemovalFacts>,
    pub family_examined: u32,
    pub family_complete: bool,
    pub graph_examined: u32,
    pub graph_complete: bool,
    pub head_flags: Option<u32>,
}
impl PackageRemovalSample {
    fn validate(&self) -> Result<(), DomainError> {
        if self.family_examined > MAX_PACKAGE_DEPENDENCY_ROWS
            || self.graph_examined > MAX_PACKAGE_DEPENDENCY_ROWS
            || (self.registration != PackageRemovalRegistration::ExactPresent
                && (self.facts.is_some()
                    || self.family_examined != 0
                    || self.family_complete
                    || self.graph_examined != 0
                    || self.graph_complete
                    || self.head_flags.is_some()))
            || self.graph_complete && self.graph_examined == 0
            || (self.graph_examined > 0 || self.graph_complete) && !self.family_complete
            || self.family_complete && self.family_examined != 1
        {
            return Err(DomainError::InvalidMetadata);
        }
        Ok(())
    }
    pub fn standalone(&self, identity: &PackageIdentity) -> bool {
        self.registration == PackageRemovalRegistration::ExactPresent
            && self
                .facts
                .as_ref()
                .is_some_and(|facts| facts.eligible_for(identity))
            && self.family_examined == 1
            && self.family_complete
            && self.graph_examined == 1
            && self.graph_complete
            && matches!(self.head_flags, Some(0 | 0x80000))
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackageRemovalReviewStatus {
    StandaloneObserved,
    NotRegistered,
    ProtectedOrUnknown,
    FamilyNotUnique,
    RelatedPackages,
    Changed,
    Unavailable,
    AccessDenied,
    InvalidMetadata,
    Limit,
    Cancelled,
    OwnerChanged,
    Unsupported,
}
#[derive(Clone, PartialEq, Eq)]
pub struct PackageRemovalReview {
    pub status: PackageRemovalReviewStatus,
    pub started_at: Option<TimestampMs>,
    pub finished_at: Option<TimestampMs>,
    pub samples: [PackageRemovalSample; 2],
}
impl PackageRemovalReview {
    pub fn validate(&self) -> Result<(), DomainError> {
        use PackageRemovalReviewStatus as S;
        for sample in &self.samples {
            sample.validate()?;
        }
        if self.finished_at.is_some() && self.started_at.is_none()
            || matches!((self.started_at,self.finished_at),(Some(a),Some(b)) if a>b)
            || self
                .samples
                .iter()
                .any(|sample| sample != &PackageRemovalSample::default())
                && self.started_at.is_none()
            || matches!(
                self.status,
                S::StandaloneObserved | S::NotRegistered | S::FamilyNotUnique | S::RelatedPackages
            ) && self.finished_at.is_none()
            || self.status == S::StandaloneObserved
                && (self.samples[0] != self.samples[1]
                    || self.samples.iter().any(|s| {
                        s.registration != PackageRemovalRegistration::ExactPresent
                            || s.facts.is_none()
                            || s.family_examined != 1
                            || !s.family_complete
                            || s.graph_examined != 1
                            || !s.graph_complete
                            || !matches!(s.head_flags, Some(0 | 0x80000))
                    }))
            || self.status == S::NotRegistered
                && !self
                    .samples
                    .iter()
                    .all(|s| s.registration == PackageRemovalRegistration::ExactAbsent)
            || self.status == S::FamilyNotUnique
                && !self
                    .samples
                    .iter()
                    .any(|s| s.family_examined >= 2 && !s.family_complete)
            || self.status == S::RelatedPackages
                && !self
                    .samples
                    .iter()
                    .any(|s| s.graph_examined >= 2 && s.graph_complete)
        {
            return Err(DomainError::InvalidMetadata);
        }
        Ok(())
    }
}
pub struct PackageRemovalNative {
    pub owner: Option<UserSid>,
    pub identity: Option<PackageIdentity>,
    pub review: PackageRemovalReview,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageRemovalProof {
    pub identity: PackageIdentity,
    pub started_at: TimestampMs,
    pub finished_at: TimestampMs,
    pub samples: [PackageRemovalSample; 2],
}
impl PackageRemovalProof {
    pub fn validate(&self) -> Result<(), DomainError> {
        self.identity.validate()?;
        for sample in &self.samples {
            sample.validate()?;
        }
        if self.started_at > self.finished_at
            || self.samples[0] != self.samples[1]
            || !self.samples.iter().all(|s| s.standalone(&self.identity))
        {
            return Err(DomainError::InvalidMetadata);
        }
        Ok(())
    }
    pub fn validate_owner(&self, owner: &UserSid) -> Result<(), DomainError> {
        self.validate()?;
        self.identity.validate_owner(owner)
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageRemovalNoDispatchReason {
    Cancelled,
    Expired,
    Changed,
    Unavailable,
    GateUnavailable,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum PackageRemovalDispatch {
    NotAttempted(PackageRemovalNoDispatchReason),
    CallRejected {
        hresult: i32,
    },
    Completed {
        extended_error: Option<i32>,
    },
    AsyncError {
        hresult: Option<i32>,
        extended_error: Option<i32>,
    },
    AsyncCancelled,
    WaitCancelled,
    TimedOut,
    Unknown,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageRemovalPostState {
    NotChecked,
    ExactPresent,
    ExactAbsent,
    Changed,
    Unavailable,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageRemovalExecutionObservation {
    pub started_at: Option<TimestampMs>,
    pub finished_at: Option<TimestampMs>,
    pub dispatch: PackageRemovalDispatch,
    pub api_attempts: u8,
    pub post_state: PackageRemovalPostState,
    pub post_attempts: u8,
}
impl PackageRemovalExecutionObservation {
    pub fn validate(&self) -> Result<(), DomainError> {
        use PackageRemovalDispatch as D;
        use PackageRemovalPostState as P;
        if self.api_attempts != u8::from(!matches!(self.dispatch, D::NotAttempted(_)))
            || self.api_attempts > 0 && self.started_at.is_none()
            || self.finished_at.is_some() && self.started_at.is_none()
            || matches!((self.started_at,self.finished_at),(Some(a),Some(b)) if a>b)
            || matches!(self.dispatch,D::CallRejected{hresult} if hresult>=0)
            || self.post_attempts > 2
            || (self.post_state == P::NotChecked) != (self.post_attempts == 0)
            || matches!(self.post_state, P::ExactPresent | P::ExactAbsent)
                && self.post_attempts != 2
            || self.post_attempts > 0
                && !matches!(
                    self.dispatch,
                    D::Completed { .. } | D::AsyncError { .. } | D::AsyncCancelled
                )
        {
            return Err(DomainError::InvalidMetadata);
        }
        Ok(())
    }
    pub fn journal_disposition(&self) -> Result<StepDisposition, DomainError> {
        self.validate()?;
        use PackageRemovalDispatch as D;
        let failure = |code: Option<i32>| OperationFailure {
            kind: FailureKind::Unknown,
            stage: FailureStage::Uninstalling,
            code: code.filter(|hr| *hr < 0).map(NativeErrorCode::HResult),
        };
        Ok(match self.dispatch {
            D::NotAttempted(PackageRemovalNoDispatchReason::Cancelled) => {
                StepDisposition::Cancelled {
                    change: ActualChange::Unchanged,
                }
            }
            D::NotAttempted(reason) => StepDisposition::Skipped {
                reason: match reason {
                    PackageRemovalNoDispatchReason::Changed => SkipReason::PreconditionsChanged,
                    PackageRemovalNoDispatchReason::GateUnavailable => SkipReason::Protected,
                    _ => SkipReason::NotApplicable,
                },
            },
            D::Completed {
                extended_error: Some(0),
            } if self.post_state == PackageRemovalPostState::ExactAbsent => {
                StepDisposition::Completed {
                    change: KnownChange::Changed,
                }
            }
            D::CallRejected { hresult } => StepDisposition::Uncertain {
                failure: failure(Some(hresult)),
            },
            D::Completed { extended_error } => StepDisposition::Uncertain {
                failure: failure(extended_error),
            },
            D::AsyncError {
                hresult,
                extended_error,
            } => StepDisposition::Uncertain {
                failure: failure(hresult.filter(|hr| *hr < 0).or(extended_error)),
            },
            _ => StepDisposition::Uncertain {
                failure: failure(None),
            },
        })
    }
    pub fn final_status(&self) -> Result<OperationStatus, DomainError> {
        Ok(match self.journal_disposition()? {
            StepDisposition::Completed { .. } => OperationStatus::PartiallyCompleted,
            StepDisposition::Cancelled { .. } => OperationStatus::Cancelled,
            StepDisposition::Skipped { .. } => OperationStatus::Failed,
            _ => OperationStatus::Uninstalling,
        })
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageRemovalEffectsConsent {
    pub data_loss: bool,
    pub dependency_removal: bool,
    pub app_shutdown: bool,
    pub noncancelable_request: bool,
}
impl PackageRemovalEffectsConsent {
    pub const fn complete(self) -> bool {
        self.data_loss && self.dependency_removal && self.app_shutdown && self.noncancelable_request
    }
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageRemovalAttemptOrigin {
    pub key: StepKey,
    pub plan_id: PlanId,
    pub plan_revision: PlanRevision,
    pub application_id: ApplicationId,
    pub target: PackageDependencyTarget,
    pub proof: PackageRemovalProof,
    pub confirmed_at: TimestampMs,
    pub effects: PackageRemovalEffectsConsent,
}
impl PackageRemovalAttemptOrigin {
    pub fn validate(&self) -> Result<(), DomainError> {
        self.key.validate()?;
        self.proof.validate()?;
        if self.key.step_index != 0
            || self.key.attempt.get() != 1
            || self.plan_revision.get() != 1
            || self.target.catalogue_revision == 0
            || self.proof.finished_at > self.confirmed_at
            || !self.effects.complete()
        {
            return Err(DomainError::InvalidMetadata);
        }
        Ok(())
    }
}
#[derive(Clone, PartialEq, Eq)]
pub struct PackageRemovalAttemptRecord {
    pub origin: PackageRemovalAttemptOrigin,
    pub observation: Option<PackageRemovalExecutionObservation>,
    pub reconciliation_required: bool,
}

impl std::fmt::Debug for PackageRemovalAttemptRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PackageRemovalAttemptRecord")
            .field("observation", &self.observation)
            .field("reconciliation_required", &self.reconciliation_required)
            .finish_non_exhaustive()
    }
}
