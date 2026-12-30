//! Explicit current-user Run/RunOnce metadata only. No command payload,
//! startup state, owner attribution, execution or registry mutation.
use rustyclear_domain::StartupCatalogueNative;
use std::sync::atomic::AtomicBool;

#[cfg(windows)]
mod native;

#[cfg(windows)]
pub fn inspect_startup_catalogue(cancel: &AtomicBool) -> StartupCatalogueNative {
    native::inspect(cancel)
}
#[cfg(not(windows))]
pub fn inspect_startup_catalogue(_: &AtomicBool) -> StartupCatalogueNative {
    StartupCatalogueNative {
        owner: None,
        report: rustyclear_domain::StartupCatalogueReport::unobserved(
            rustyclear_domain::StartupCatalogueStatus::Unsupported,
        ),
    }
}
