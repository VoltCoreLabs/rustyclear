//! Read-only discovery orchestration and typed reconciliation. No operation executor.
pub mod evidence;
pub mod inventory;
mod package_removal;
pub mod packages;
pub use package_removal::{
    PackageRemovalExecutionSession, prepare_package_removal, review_package_removal,
};
pub mod review;
pub mod security;
pub mod services;
pub mod uninstall;
