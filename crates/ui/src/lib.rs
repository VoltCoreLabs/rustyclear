//! Shared local assets, design tokens, and GPUI components for RustyClear.

pub mod assets;
pub mod components;
pub mod theme;

#[cfg(all(test, target_os = "windows"))]
mod gallery;
