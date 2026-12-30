//! Explicit current-user registered-package inventory and separately selected
//! family-data metadata. Not package acquisition provenance, executable or
//! ownership evidence. No all-user, staged/provisioned or deployment actions.
use rustyclear_domain::{
    PackageDataNative, PackageDataScope, PackageDependencyNative, PackageIdentity,
    PackageNativeScan, UserSid,
};
use std::{fmt, sync::atomic::AtomicBool};

#[cfg(windows)]
mod dependencies;
#[cfg(windows)]
pub(crate) use dependencies::observe_data_head;
#[cfg(windows)]
mod native;
#[cfg(windows)]
pub(crate) mod removal;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackageError {
    Unavailable,
    Unsupported,
}
impl fmt::Display for PackageError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(match self {
            Self::Unavailable => "Current package owner unavailable",
            Self::Unsupported => "Supported ordinary Windows x64 process required",
        })
    }
}
impl std::error::Error for PackageError {}

/// Query only the validated actual ordinary current process token. No package
/// query here. The Store separately rechecks this before reading/committing a
/// current-owner catalogue. Raw SID is never a presentation/log field.
#[cfg(windows)]
pub fn current_package_owner() -> Result<UserSid, PackageError> {
    use crate::helper::{HelperError, review_owner};
    review_owner().map_err(|error| match error {
        HelperError::Unsupported => PackageError::Unsupported,
        _ => PackageError::Unavailable,
    })
}
#[cfg(not(windows))]
pub fn current_package_owner() -> Result<UserSid, PackageError> {
    Err(PackageError::Unsupported)
}

/// Call off the UI on a dedicated worker thread. Its own MTA and every COM
/// interface stay on that thread; only owned bounded observations leave the
/// adapter. Cancellation/work deadline are cooperative around synchronous
/// native calls, not a hard interruption of a blocked Windows provider.
#[cfg(windows)]
pub fn discover_current_packages(cancel: &AtomicBool) -> PackageNativeScan {
    native::discover(cancel)
}
#[cfg(not(windows))]
pub fn discover_current_packages(_: &AtomicBool) -> PackageNativeScan {
    PackageNativeScan {
        owner: None,
        started_at: None,
        finished_at: None,
        status: rustyclear_domain::PackageScanStatus::Unsupported,
        examined: 0,
        skipped: 0,
        issues: 0,
        observations: Vec::new(),
    }
}

/// Explicit worker observation for the selected, Store-bound current-user
/// registered package identity. The native adapter rechecks the actual owner
/// and exact head in both fresh samples. This is a reported direct relationship
/// snapshot, never a package-removal, closure, or ownership authorization.
#[cfg(windows)]
pub fn inspect_package_dependencies(
    owner: &UserSid,
    identity: &PackageIdentity,
    cancel: &AtomicBool,
) -> PackageDependencyNative {
    dependencies::inspect(owner, identity, cancel)
}
#[cfg(not(windows))]
pub fn inspect_package_dependencies(
    _: &UserSid,
    _: &PackageIdentity,
    _: &AtomicBool,
) -> PackageDependencyNative {
    PackageDependencyNative {
        owner: None,
        head: None,
        started_at: None,
        finished_at: None,
        status: rustyclear_domain::PackageDependencyStatus::Unsupported,
        first_examined: 0,
        second_examined: 0,
        first_duplicates: 0,
        second_duplicates: 0,
        related: Vec::new(),
    }
}

/// Explicit current owner, Store-bound selected package family and selected
/// nonempty fixed category subset. Immediate qualified metadata only, never
/// contents, recursive traversal, cleanup or ownership/reclaim authority.
#[cfg(windows)]
pub fn inspect_package_family_data(
    owner: &UserSid,
    identity: &PackageIdentity,
    scope: PackageDataScope,
    cancel: &AtomicBool,
) -> PackageDataNative {
    crate::evidence::package_data::inspect(owner, identity, scope, cancel)
}
#[cfg(not(windows))]
pub fn inspect_package_family_data(
    _: &UserSid,
    _: &PackageIdentity,
    scope: PackageDataScope,
    _: &AtomicBool,
) -> PackageDataNative {
    PackageDataNative {
        owner: None,
        head: None,
        head_flags: None,
        scope,
        started_at: None,
        finished_at: None,
        status: rustyclear_domain::PackageDataStatus::Unsupported,
        categories: None,
    }
}
