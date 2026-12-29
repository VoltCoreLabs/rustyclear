//! Logical-pixel geometry shared by desktop screens (DESIGN_SPEC.md §6).

use gpui::{Pixels, px};

pub const WINDOW_WIDTH: f32 = 1280.;
pub const WINDOW_HEIGHT: f32 = 800.;
pub const MIN_WINDOW_WIDTH: f32 = 960.;
pub const MIN_WINDOW_HEIGHT: f32 = 640.;
pub const TITLE_BAR_HEIGHT: f32 = 40.;
pub const SIDEBAR_WIDTH: f32 = 216.;
pub const SIDEBAR_COMPACT_WIDTH: f32 = 56.;
pub const SIDEBAR_ROW_HEIGHT: f32 = 36.;
pub const STATUS_BAR_HEIGHT: f32 = 28.;
pub const CONTENT_PADDING: f32 = 24.;
pub const TOOLBAR_HEIGHT: f32 = 40.;
pub const HEADER_MIN_HEIGHT: f32 = 56.;
pub const HEADER_MAX_HEIGHT: f32 = 72.;
pub const TABLE_HEADER_HEIGHT: f32 = 36.;
pub const TABLE_ROW_HEIGHT: f32 = 44.;
pub const TABLE_COMPACT_ROW_HEIGHT: f32 = 36.;
pub const INSPECTOR_WIDTH: f32 = 340.;
pub const INSPECTOR_MIN_WIDTH: f32 = 300.;
pub const INSPECTOR_MAX_WIDTH: f32 = 480.;
pub const COMPACT_SIDEBAR_THRESHOLD: f32 = 1120.;
pub const INSPECTOR_OVERLAY_THRESHOLD: f32 = 1000.;
pub const BORDER: f32 = 1.;
pub const FOCUS_RING: f32 = 2.;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Spacing {
    S4 = 4,
    S8 = 8,
    S12 = 12,
    S16 = 16,
    S20 = 20,
    S24 = 24,
    S32 = 32,
    S40 = 40,
    S48 = 48,
}

impl Spacing {
    pub fn px(self) -> Pixels {
        px(self as u8 as f32)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Radius {
    Small = 4,
    Control = 6,
    Panel = 8,
    Dialog = 12,
}

impl Radius {
    pub fn px(self) -> Pixels {
        px(self as u8 as f32)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Density {
    #[default]
    Standard,
    Compact,
}

impl Density {
    pub fn table_row_height(self) -> Pixels {
        px(match self {
            Self::Standard => TABLE_ROW_HEIGHT,
            Self::Compact => TABLE_COMPACT_ROW_HEIGHT,
        })
    }
}
