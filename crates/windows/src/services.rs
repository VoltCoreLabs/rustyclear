//! Explicit accessible local SCM metadata only. No service control, process
//! identifiers, arbitrary endpoint or raw configuration in the report.
use rustyclear_domain::{
    ServiceCatalogueNative, ServiceCatalogueRow, ServiceConfigNative, UserSid,
};
use std::{sync::atomic::AtomicBool, time::Instant};

#[cfg(windows)]
mod native;

#[cfg(windows)]
pub fn inspect_service_catalogue(cancel: &AtomicBool) -> ServiceCatalogueNative {
    native::catalogue(cancel)
}
#[cfg(not(windows))]
pub fn inspect_service_catalogue(_: &AtomicBool) -> ServiceCatalogueNative {
    ServiceCatalogueNative {
        owner: None,
        report: rustyclear_domain::ServiceCatalogueReport::unobserved(
            rustyclear_domain::ServiceCatalogueStatus::Unsupported,
        ),
    }
}
#[cfg(windows)]
pub fn inspect_selected_service(
    owner: &UserSid,
    row: &ServiceCatalogueRow,
    deadline: Instant,
    cancel: &AtomicBool,
) -> ServiceConfigNative {
    native::selected(owner, row, deadline, cancel)
}
#[cfg(not(windows))]
pub fn inspect_selected_service(
    _: &UserSid,
    row: &ServiceCatalogueRow,
    _: Instant,
    _: &AtomicBool,
) -> ServiceConfigNative {
    ServiceConfigNative {
        owner: None,
        report: rustyclear_domain::ServiceConfigReport::unobserved(
            row.validate().is_ok().then(|| row.key.clone()),
            rustyclear_domain::ServiceConfigStatus::Unsupported,
        ),
    }
}
