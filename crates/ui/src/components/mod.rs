//! Reusable primitives for real desktop actions (DESIGN_SPEC.md §8).

mod button;
mod history;
mod history_detail;

pub use button::{ButtonSize, ButtonState, ButtonVariant, button, button_sized};
pub use history::{
    HISTORY_PAGE_LIMIT, HistoryRowData, HistorySelectionRow, HistoryState, HistoryTone,
    bind_history_keys, history_panel, history_panel_selectable,
};

pub mod disk_analysis;
pub mod evidence;
pub mod helper_diagnostics;
pub mod loaded_scope;
pub mod local_rules;
pub mod navigation;
pub mod packages;
pub mod plan_review;
pub use plan_review::{standard_uninstall, uninstall_preflight};
pub mod portable_catalog;
pub mod programs;
pub mod quarantine;
pub mod search;
pub mod services;
pub mod snapshots;
pub mod startup;
pub use snapshots::{export as snapshot_export, manual as manual_snapshot};

pub use history_detail::{
    HISTORY_DETAIL_PAGE_LIMIT, HistoryAuditData, HistoryCopyControl, HistoryDetailData,
    HistoryDetailState, HistoryErrorLocation, HistoryFailureData, HistoryOutcomeData,
    HistoryStepData, HistoryTransitionData, history_detail_panel,
};
