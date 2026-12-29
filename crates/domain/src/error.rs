use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum DomainError {
    #[error("nil identifier")]
    NilId,
    #[error("invalid identifier")]
    InvalidId,
    #[error("invalid timestamp or timestamp ordering")]
    InvalidTimestamp,
    #[error("invalid plan revision")]
    InvalidRevision,
    #[error("invalid Windows text")]
    InvalidWindowsText,
    #[error("invalid or noncanonical SID")]
    InvalidSid,
    #[error("invalid application identity")]
    InvalidIdentity,
    #[error("application identity and scope disagree")]
    ScopeMismatch,
    #[error("invalid or incomplete metadata")]
    InvalidMetadata,
    #[error("confidence must be between 0 and 100")]
    InvalidConfidence,
    #[error("invalid or unsafe plan")]
    InvalidPlan,
    #[error("operation state transition is not permitted")]
    InvalidTransition,
    #[error("invalid operation failure evidence")]
    InvalidOperationFailure,
    #[error("invalid operation audit evidence")]
    InvalidAudit,
    #[error("step outcome does not match intent")]
    InvalidStep,
    #[error("invalid quarantine metadata")]
    InvalidQuarantine,
    #[error("invalid persisted window geometry")]
    InvalidWindowGeometry,
}
