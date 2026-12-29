//! Read-only scoped object evidence. These presentation DTOs carry no execution,
//! backup, or selection authority. The owning screen binds result generation,
//! scan consent, filtering, keyboard focus, and stable candidate identity.

mod coverage;
mod details;
pub mod msi;
mod table;

pub use coverage::{
    EvidenceCoverageRow, EvidenceCoverageStatus, EvidenceOriginReason, EvidenceScanState,
    evidence_coverage, evidence_scan_status,
};
pub use details::{
    EVIDENCE_FACT_LIMIT, EVIDENCE_OWNER_LIMIT, EvidenceDetailsData, EvidenceFact,
    EvidenceOwnerEdge, EvidencePolarity, EvidenceRelationship, evidence_details,
};
pub use table::{
    EVIDENCE_ROW_LIMIT, EvidenceOwnership, EvidenceProtection, EvidenceRowData, evidence_row,
    evidence_table,
};

use crate::{
    assets::{IconName, IconSize, icon},
    theme::{ColorRole as C, Palette, Radius, Spacing, TextStyle},
};
use gpui::{Div, ParentElement, SharedString, Styled, div};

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
                    .text_color(palette.color(C::TextSecondary))
                    .whitespace_normal()
                    .child(label),
            ),
        )
        .child(TextStyle::Body.apply(div().whitespace_normal().child(value.into())))
}
