//! Explicit read-only quarantine vault observations. No receipt is created,
//! no original is read, and no check authorizes restore/purge or status changes.
use rustyclear_domain::{
    QuarantineArtifactObservation, QuarantinePayloadReceipt, QuarantineVaultObservation, UserSid,
};
use std::sync::atomic::AtomicBool;

#[cfg(windows)]
pub fn check_vault(cancel: &AtomicBool) -> QuarantineVaultObservation {
    crate::evidence::quarantine::check_vault(cancel)
}
#[cfg(not(windows))]
pub fn check_vault(_: &AtomicBool) -> QuarantineVaultObservation {
    QuarantineVaultObservation::Unsupported
}
/// Verify receipt presence/physical metadata only; never read payload bytes.
#[cfg(windows)]
pub fn inspect_payload(
    receipt: &QuarantinePayloadReceipt,
    manifest_owner: &UserSid,
    cancel: &AtomicBool,
) -> QuarantineArtifactObservation {
    crate::evidence::quarantine::inspect(receipt, manifest_owner, cancel, false)
}
#[cfg(not(windows))]
pub fn inspect_payload(
    _: &QuarantinePayloadReceipt,
    _: &UserSid,
    _: &AtomicBool,
) -> QuarantineArtifactObservation {
    QuarantineArtifactObservation::Unsupported
}
/// Separate explicit check of the stored payload's exact unnamed bytes.
/// Receipt and expected SID come from the validated existing manifest, not UI
/// path input; the native adapter verifies the actual current user before I/O.
#[cfg(windows)]
pub fn verify_payload(
    receipt: &QuarantinePayloadReceipt,
    manifest_owner: &UserSid,
    cancel: &AtomicBool,
) -> QuarantineArtifactObservation {
    crate::evidence::quarantine::inspect(receipt, manifest_owner, cancel, true)
}
#[cfg(not(windows))]
pub fn verify_payload(
    _: &QuarantinePayloadReceipt,
    _: &UserSid,
    _: &AtomicBool,
) -> QuarantineArtifactObservation {
    QuarantineArtifactObservation::Unsupported
}
