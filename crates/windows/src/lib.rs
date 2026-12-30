//! Windows adapters. The platform layer does not own UI or execute removal plans.

#![deny(unsafe_op_in_unsafe_fn)]

pub mod appx;
mod data_path;
pub mod discovery;
pub mod evidence;
pub mod helper;
mod host;
pub mod metadata;
pub mod package_removal;
pub mod portable;
pub mod quarantine;
pub mod quarantine_copy;
mod query_clipboard;
pub mod security;
pub mod services;
pub mod snapshot_export;
pub mod standard_uninstall;
pub mod startup;
mod storage_guard;
#[cfg(windows)]
mod token_sid;
pub mod uninstall;
pub mod window_geometry;

pub use host::{Architecture, HostError, HostStatus, probe_host};

pub use data_path::{DataPathError, current_user_local_app_data};
pub use storage_guard::{
    guard_local_storage_dir, guard_regular_storage_file, publish_new_storage_db,
};

pub use query_clipboard::{QueryClipboardError, read_query_clipboard_text};
