//! Read-only discovery orchestration and typed reconciliation. No operation executor.
pub mod evidence;
pub mod inventory;
mod package_removal;
pub use package_removal::{
    PackageRemovalExecutionSession, prepare_package_removal, review_package_removal,
};
pub mod packages;
mod quarantine_copy;
pub use quarantine_copy::{QuarantineCopySession, prepare_quarantine_copy, review_quarantine_copy};
pub mod review;
pub mod security;
pub mod services;
pub mod startup;
pub mod uninstall;
