//! Explicit read-only provider method preflight from the current sealed review.
//! No executable launch, installer invocation, command output or authority.
use rustyclear_domain::{UninstallProviderBinding, UninstallProviderNative, UserSid};
use std::{sync::atomic::AtomicBool, time::Instant};

/// Token-only actual ordinary current owner, used by Store before the sealed
/// preflight read and again before retaining its result. No provider query.
#[cfg(windows)]
pub fn current_uninstall_owner() -> Option<UserSid> {
    crate::helper::review_owner().ok()
}
#[cfg(not(windows))]
pub fn current_uninstall_owner() -> Option<UserSid> {
    None
}

/// Work on an explicit selected Store-bound method, never UI free-form input.
/// Same sealed deadline and cancellation; no hidden execution or open action.
#[cfg(windows)]
pub fn inspect_uninstall_provider(
    binding: &UninstallProviderBinding,
    deadline: Instant,
    cancel: &AtomicBool,
) -> UninstallProviderNative {
    crate::evidence::uninstall::inspect(binding, deadline, cancel)
}
#[cfg(not(windows))]
pub fn inspect_uninstall_provider(
    _: &UninstallProviderBinding,
    _: Instant,
    _: &AtomicBool,
) -> UninstallProviderNative {
    UninstallProviderNative {
        owner: None,
        started_at: None,
        finished_at: None,
        status: rustyclear_domain::UninstallProviderStatus::Unsupported,
        observation: None,
        matched_identity: None,
    }
}
