//! Historical comparison of two explicitly selected local saved scans. These
//! presentation DTOs hold no raw identities, payload, backup, or action authority.

mod chooser;
mod diff;
pub mod export;
pub mod manual;
pub(super) mod table;

pub use chooser::{
    SnapshotChoiceRowState, SnapshotHeaderData, SnapshotSide, snapshot_choice_row,
    snapshot_choice_table, snapshot_compare_consent_panel, snapshot_coverage_panel,
    snapshot_side_panel,
};
pub use diff::{
    SnapshotDiffCountsData, SnapshotDiffDetailData, SnapshotDiffDisposition, SnapshotDiffReason,
    SnapshotDiffRowData, SnapshotFileComparability, SnapshotRecordedData, SnapshotRecordedKind,
    SnapshotRecordedOwner, SnapshotRegistryValueName, snapshot_diff_detail_panel,
    snapshot_diff_row, snapshot_diff_summary_panel, snapshot_diff_table,
};

use gpui::{Div, ParentElement, SharedString, Styled, div};
use unicode_segmentation::UnicodeSegmentation;

use crate::{
    assets::{IconName, IconSize, icon},
    theme::{ColorRole as C, Palette, Radius, Spacing, TextStyle},
};

pub const SNAPSHOT_CHOICE_LIMIT: usize = 100;
pub const SNAPSHOT_DIFF_LIMIT: usize = 10_000;

fn notice(
    title: &'static str,
    detail: impl Into<SharedString>,
    warning: bool,
    palette: Palette,
) -> Div {
    let (symbol, fg, bg) = if warning {
        (IconName::Warning, C::Warning, C::WarningSoft)
    } else {
        (IconName::Info, C::Info, C::InfoSoft)
    };
    div()
        .min_w_0()
        .flex()
        .items_start()
        .gap(Spacing::S8.px())
        .rounded(Radius::Panel.px())
        .p(Spacing::S12.px())
        .bg(palette.color(bg))
        .child(icon(symbol, IconSize::Toolbar, palette.color(fg)))
        .child(
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .flex_col()
                .gap(Spacing::S4.px())
                .child(TextStyle::BodyEmphasis.apply(div().whitespace_normal().child(title)))
                .child(TextStyle::Body.apply(div().whitespace_normal().child(detail.into()))),
        )
}

fn section(label: &'static str, palette: Palette) -> Div {
    div()
        .min_w_0()
        .flex()
        .flex_col()
        .gap(Spacing::S8.px())
        .p(Spacing::S12.px())
        .rounded(Radius::Panel.px())
        .bg(palette.color(C::Surface))
        .border_1()
        .border_color(palette.color(C::Border))
        .child(TextStyle::SectionTitle.apply(div().whitespace_normal().child(label)))
}

fn fact(label: &'static str, value: impl Into<SharedString>, palette: Palette) -> Div {
    div()
        .min_w_0()
        .flex()
        .flex_col()
        .gap(Spacing::S4.px())
        .child(
            TextStyle::Caption.apply(
                div()
                    .whitespace_normal()
                    .text_color(palette.color(C::TextSecondary))
                    .child(label),
            ),
        )
        .child(TextStyle::Body.apply(div().whitespace_normal().child(value.into())))
}

/// The supplied label is already the owner's safe recorded text. Preserve the
/// exact text at narrow widths without exposing a copy/open operation.
fn recorded_fact(label: &'static str, value: Option<&SharedString>, palette: Palette) -> Div {
    let Some(value) = value else {
        return fact(label, "Не отображается", palette);
    };
    let mut parts = Vec::new();
    let mut part = String::new();
    for (index, grapheme) in value.as_ref().graphemes(true).enumerate() {
        if index != 0 && index.is_multiple_of(12) {
            parts.push(std::mem::take(&mut part));
        }
        part.push_str(grapheme);
    }
    if !part.is_empty() {
        parts.push(part);
    }
    div()
        .min_w_0()
        .flex()
        .flex_col()
        .gap(Spacing::S4.px())
        .child(
            TextStyle::Caption.apply(
                div()
                    .whitespace_normal()
                    .text_color(palette.color(C::TextSecondary))
                    .child(label),
            ),
        )
        .child(
            div()
                .min_w_0()
                .flex()
                .flex_wrap()
                .children(parts.into_iter().map(|part| {
                    TextStyle::Technical.apply(div().flex_none().whitespace_normal().child(part))
                })),
        )
}
