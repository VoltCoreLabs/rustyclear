use super::{super::programs::tooltip_builder, notice};
use crate::theme::{ColorRole as C, Palette, Radius, Spacing, TextStyle, geometry};
use gpui::{
    App, Div, ElementId, Pixels, ScrollHandle, SharedString, Stateful, UniformListScrollHandle,
    Window, div, prelude::*, px, uniform_list,
};
use std::ops::Range;

/// Maximum candidate records in the scoped graph contract. The owning screen
/// reports actual counts and coverage independently of its filtered viewport.
pub const EVIDENCE_ROW_LIMIT: usize = 5000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvidenceOwnership {
    ExclusiveVerified,
    Shared,
    Unknown,
}
impl EvidenceOwnership {
    pub(super) const fn label(self) -> &'static str {
        match self {
            Self::ExclusiveVerified => "Исключительная",
            Self::Shared => "Общая",
            Self::Unknown => "Не установлена",
        }
    }
    pub(super) const fn role(self) -> C {
        match self {
            Self::ExclusiveVerified => C::Info,
            Self::Shared | Self::Unknown => C::Warning,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvidenceProtection {
    Protected,
    NotProtected,
    Unknown,
}
impl EvidenceProtection {
    pub(super) const fn label(self) -> &'static str {
        match self {
            Self::Protected => "Защищён",
            Self::NotProtected => "Не выявлена",
            Self::Unknown => "Не проверена",
        }
    }
    pub(super) const fn role(self) -> C {
        match self {
            Self::Protected => C::Danger,
            Self::Unknown => C::Warning,
            Self::NotProtected => C::TextSecondary,
        }
    }
}

/// Current scoped presentation only. The key is a stable non-path candidate
/// identifier; the owner resolves actions against the active report generation.
#[derive(Clone)]
pub struct EvidenceRowData {
    pub key: ElementId,
    pub title: SharedString,
    pub location: SharedString,
    pub category: SharedString,
    pub ownership: EvidenceOwnership,
    pub protection: EvidenceProtection,
    pub confidence: u8,
    pub logical_size: SharedString,
    pub allocated_size: SharedString,
    pub status: SharedString,
}

const MARKER_WIDTH: f32 = 8.;
const COLUMNS: [(f32, &str); 8] = [
    (280., "Объект / расположение"),
    (132., "Категория"),
    (150., "Принадлежность"),
    (136., "Защита"),
    (110., "Баллы связи"),
    (128., "Логический размер"),
    (128., "На диске"),
    (172., "Статус проверки"),
];

fn table_width() -> Pixels {
    px(MARKER_WIDTH + 4. + COLUMNS.iter().map(|(width, _)| width).sum::<f32>())
}

/// Fixed header and actual uniform-list virtualization share the horizontal
/// scroller. The owner supplies bounded height and the filtered visible range.
pub fn evidence_table(
    count: usize,
    scroll: UniformListScrollHandle,
    horizontal: ScrollHandle,
    processor: impl Fn(Range<usize>, &mut Window, &mut App) -> Vec<Stateful<Div>> + 'static,
    palette: Palette,
) -> Div {
    div()
        .min_w_0()
        .min_h_0()
        .flex_1()
        .flex()
        .flex_col()
        .rounded(Radius::Panel.px())
        .border_1()
        .border_color(palette.color(C::Border))
        .bg(palette.color(C::Surface))
        .when(count > EVIDENCE_ROW_LIMIT, |this| {
            this.child(notice(
                "Список отображён частично",
                format!("Показано {} из {count} кандидатов.", EVIDENCE_ROW_LIMIT),
                true,
                palette,
            ))
        })
        .child(
            div()
                .id("evidence-horizontal")
                .min_w_0()
                .min_h_0()
                .flex_1()
                .overflow_x_scroll()
                .track_scroll(&horizontal)
                .child(
                    div()
                        .w(table_width())
                        .h_full()
                        .flex()
                        .flex_col()
                        .child(header(palette))
                        .child(
                            uniform_list(
                                "evidence-candidates",
                                count.min(EVIDENCE_ROW_LIMIT),
                                processor,
                            )
                            .flex_1()
                            .min_h_0()
                            .w_full()
                            .track_scroll(scroll),
                        ),
                ),
        )
}

fn header(palette: Palette) -> Div {
    TextStyle::Table.apply(
        div()
            .w(table_width())
            .h(px(geometry::TABLE_HEADER_HEIGHT))
            .flex_shrink_0()
            .flex()
            .items_center()
            .bg(palette.color(C::SurfaceSubtle))
            .text_color(palette.color(C::TextSecondary))
            .border_2()
            .border_color(palette.color(C::Window).opacity(0.))
            .child(div().w(px(MARKER_WIDTH)).flex_none())
            .children(COLUMNS.iter().enumerate().map(|(index, (width, label))| {
                cell(*width)
                    .id(("evidence-header", index))
                    .truncate()
                    .child(*label)
                    .tooltip(tooltip_builder((*label).into(), palette))
            })),
    )
}

fn cell(width: f32) -> Div {
    div()
        .w(px(width))
        .flex_none()
        .min_w_0()
        .px(Spacing::S8.px())
}
fn value_cell(
    key: &'static str,
    column: usize,
    value: SharedString,
    color: C,
    right: bool,
    palette: Palette,
) -> Stateful<Div> {
    cell(COLUMNS[column].0)
        .id(key)
        .text_color(palette.color(color))
        .when(right, |this| this.text_right())
        .truncate()
        .child(value.clone())
        .tooltip(tooltip_builder(value, palette))
}

/// Scores are a bounded heuristic, not a probability.
pub(super) fn confidence_text(score: u8) -> SharedString {
    if score > 100 {
        "Некорректная оценка".into()
    } else {
        format!("{score}/100").into()
    }
}

/// Single click opens evidence details; no checkbox, mutation handler or
/// per-item Tab stop. The owner supplies actual list focus/keyboard navigation.
pub fn evidence_row(
    data: &EvidenceRowData,
    index: usize,
    focused: bool,
    selected: bool,
    palette: Palette,
    on_inspect: impl Fn(usize, &mut Window, &mut App) + 'static,
) -> Stateful<Div> {
    let fill = palette.color(if selected { C::AccentSoft } else { C::Surface });
    let hover = palette.color(if selected {
        C::AccentSoft
    } else {
        C::SurfaceHover
    });
    let pressed = palette.color(if selected {
        C::AccentSoft
    } else {
        C::SurfacePressed
    });
    let focus = palette
        .color(if focused { C::Focus } else { C::Window })
        .opacity(if focused { 1. } else { 0. });
    let tooltip: SharedString =
        format!("{}\n{}\nОткрыть сведения", data.title, data.location).into();

    TextStyle::Table.apply(
        div()
            .id(data.key.clone())
            .w(table_width())
            .h(px(geometry::TABLE_ROW_HEIGHT))
            .flex_none()
            .flex()
            .items_center()
            .border_2()
            .border_color(focus)
            .bg(fill)
            .text_color(palette.color(C::Text))
            .cursor_pointer()
            .hover(move |style| style.bg(hover))
            .active(move |style| style.bg(pressed))
            .on_click(move |_, window, cx| on_inspect(index, window, cx))
            .child(
                div()
                    .flex_none()
                    .w(px(MARKER_WIDTH))
                    .h_full()
                    .when(selected, |this| this.bg(palette.color(C::Accent))),
            )
            .child(
                cell(COLUMNS[0].0)
                    .id("evidence-location")
                    .flex()
                    .flex_col()
                    .child(div().min_w_0().truncate().child(data.title.clone()))
                    .child(
                        TextStyle::Caption.apply(
                            div()
                                .min_w_0()
                                .truncate()
                                .text_color(palette.color(C::TextSecondary))
                                .child(data.location.clone()),
                        ),
                    )
                    .tooltip(tooltip_builder(tooltip, palette)),
            )
            .child(value_cell(
                "category",
                1,
                data.category.clone(),
                C::Text,
                false,
                palette,
            ))
            .child(value_cell(
                "ownership",
                2,
                data.ownership.label().into(),
                data.ownership.role(),
                false,
                palette,
            ))
            .child(value_cell(
                "protection",
                3,
                data.protection.label().into(),
                data.protection.role(),
                false,
                palette,
            ))
            .child(value_cell(
                "confidence",
                4,
                confidence_text(data.confidence),
                C::Text,
                true,
                palette,
            ))
            .child(value_cell(
                "logical-size",
                5,
                data.logical_size.clone(),
                C::Text,
                true,
                palette,
            ))
            .child(value_cell(
                "allocated-size",
                6,
                data.allocated_size.clone(),
                C::Text,
                true,
                palette,
            ))
            .child(value_cell(
                "status",
                7,
                data.status.clone(),
                C::Text,
                false,
                palette,
            )),
    )
}
