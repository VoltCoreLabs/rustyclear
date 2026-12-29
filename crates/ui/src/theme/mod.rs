//! Semantic visual roles from DESIGN_SPEC.md.

mod colors;
pub mod geometry;
mod typography;

pub use colors::{ColorRole, Palette, ThemeMode};
pub use geometry::{Density, Radius, Spacing};
pub use typography::{FALLBACK_FONT_FAMILY, FONT_FAMILY, TextStyle, font_for_ui};
