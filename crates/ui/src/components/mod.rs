//! Reusable primitives for real desktop actions (DESIGN_SPEC.md §8).

mod button;
mod history;

pub use button::{ButtonSize, ButtonState, ButtonVariant, button, button_sized};
pub use history::{HISTORY_PAGE_LIMIT, HistoryRowData, HistoryState, HistoryTone, history_panel};

pub mod loaded_scope;
pub mod navigation;
pub mod plan_review;
pub mod programs;
pub mod search;
