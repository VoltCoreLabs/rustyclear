//! Persistent, platform-independent records. These describe observations and plans;
//! they never authorize or execute a system change.
mod application;
mod audit;
mod candidate;
mod disk_analysis;
mod error;
mod evidence;
mod evidence_msi;
mod evidence_msi_registry;
mod evidence_msi_service;
mod helper_protocol;
mod id;
mod operation;
mod package_data;
mod package_dependencies;
mod package_removal;
mod packages;
mod plan;
mod portable;
mod quarantine;
mod rules;
mod services;
mod snapshot_compare;
mod snapshot_export;
mod standard_uninstall;
mod startup;
mod uninstall;
mod window_geometry;
mod windows_text;

pub use application::*;
pub use audit::*;
pub use candidate::*;
pub use disk_analysis::*;
pub use error::*;
pub use evidence::*;
pub use evidence_msi::*;
pub use evidence_msi_registry::*;
pub use evidence_msi_service::*;
pub use helper_protocol::*;
pub use id::*;
pub use operation::*;
pub use package_data::*;
pub use package_dependencies::*;
pub use package_removal::*;
pub use packages::*;
pub use plan::*;
pub use portable::*;
pub use quarantine::*;
pub use rules::*;
pub use services::*;
pub use snapshot_compare::*;
pub use snapshot_export::*;
pub use standard_uninstall::*;
pub use startup::*;
pub use uninstall::*;
pub use window_geometry::WindowGeometry;
pub use windows_text::*;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThemePreference {
    #[default]
    System,
    Light,
    Dark,
}
