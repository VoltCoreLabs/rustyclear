use std::ops::Range;

use gpui::{
    App, Div, Pixels, ScrollHandle, SharedString, Stateful, UniformListScrollHandle, Window, div,
    prelude::*, px, uniform_list,
};

use crate::{
    components::programs::tooltip_builder,
    theme::{ColorRole as C, Palette, Radius, Spacing, TextStyle, geometry},
};

use super::super::notice;
use super::{RECOVERY_WORKLIST_PAGE_LIMIT, RecoveryJournalOutcome, RecoveryWorklistRowData};

const MARKER_WIDTH: f32 = 8.;
const COLUMNS: [(f32, &str); 6] = [
    (265., "Приложение / шаг резервирования"),
    (185., "Результат по журналу"),
    (170., "Связанный манифест"),
    (170., "Отдельная копия"),
    (180., "Причины сверки"),
    (200., "Запись намерения"),
];

fn table_width() -> Pixels {
    px(MARKER_WIDTH + 4. + COLUMNS.iter().map(|(width, _)| width).sum::<f32>())
}

/// Actual bounded page of review reasons, not all unresolved records or a
/// system-health result. The owner exposes the real continuation cursor.
pub fn recovery_worklist_table(
    count: usize,
    scroll: UniformListScrollHandle,
    horizontal: ScrollHandle,
    processor: impl Fn(Range<usize>, &mut Window, &mut App) -> Vec<Stateful<Div>> + 'static,
    palette: Palette,
) -> Div {
    let panel = div()
        .min_w_0()
        .min_h_0()
        .flex_1()
        .flex()
        .flex_col()
        .rounded(Radius::Panel.px())
        .border_1()
        .border_color(palette.color(C::Border))
        .bg(palette.color(C::Surface));
    if count == 0 {
        return panel.child(notice(
            "На текущей странице нет записей для сверки",
            "Это результат ограниченной страницы, не заключение о состоянии других записей или системы. У страницы может быть продолжение даже при пустом списке.",
            false,
            palette,
        ));
    }
    panel
        .when(count > RECOVERY_WORKLIST_PAGE_LIMIT, |this| {
            this.child(notice(
                "Страница отображена частично",
                format!(
                    "Показано {} из {count} записей страницы.",
                    RECOVERY_WORKLIST_PAGE_LIMIT
                ),
                true,
                palette,
            ))
        })
        .child(
            div()
                .id("recovery-worklist-horizontal")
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
                                "recovery-worklist-list",
                                count.min(RECOVERY_WORKLIST_PAGE_LIMIT),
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
                    .id(("recovery-worklist-header", index))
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
    role: C,
    palette: Palette,
) -> Stateful<Div> {
    cell(COLUMNS[column].0)
        .id(key)
        .text_color(palette.color(role))
        .truncate()
        .child(value.clone())
        .tooltip(tooltip_builder(value, palette))
}

/// Inspect only: no repair, retry, resolve or purge action is emitted by a row.
/// The owner associates rendered index with the current exact journal stamp.
pub fn recovery_worklist_row(
    data: &RecoveryWorklistRowData,
    index: usize,
    focused: bool,
    selected: bool,
    palette: Palette,
    interactive: bool,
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
    let focus_visible = focused && interactive;
    let focus = palette
        .color(if focus_visible { C::Focus } else { C::Window })
        .opacity(if focus_visible { 1. } else { 0. });
    let label_tooltip: SharedString = format!("{}\n{}", data.application, data.step).into();
    let journal_color = if matches!(
        data.journal,
        RecoveryJournalOutcome::Missing
            | RecoveryJournalOutcome::Uncertain
            | RecoveryJournalOutcome::Failed
            | RecoveryJournalOutcome::RebootRequired
    ) {
        C::Warning
    } else {
        C::Text
    };
    let manifest: SharedString = data.manifest.map_or_else(
        || "Не связан".into(),
        |manifest| {
            format!(
                "{} · квитанция: {}",
                manifest.status.label(),
                if manifest.receipt_recorded {
                    "есть"
                } else {
                    "нет"
                }
            )
            .into()
        },
    );
    let reasons: SharedString = if let Some(first) = data.reasons.first() {
        if data.reasons.len() > 1 {
            format!("{} · +{}", first.label(), data.reasons.len() - 1).into()
        } else {
            first.label().into()
        }
    } else {
        "Нет перечисленных пробелов в доказательствах".into()
    };
    let reasons_tooltip: SharedString = if data.reasons.is_empty() {
        "Нет перечисленных пробелов в доказательствах".into()
    } else {
        data.reasons
            .iter()
            .take(super::RECOVERY_REASON_LIMIT)
            .map(|reason| reason.label())
            .collect::<Vec<_>>()
            .join("\n")
            .into()
    };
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
            .when(interactive, |this| {
                this.cursor_pointer()
                    .hover(move |style| style.bg(hover))
                    .active(move |style| style.bg(pressed))
                    .on_click(move |_, window, cx| on_inspect(index, window, cx))
            })
            .child(
                div()
                    .flex_none()
                    .w(px(MARKER_WIDTH))
                    .h_full()
                    .when(selected, |this| this.bg(palette.color(C::Accent))),
            )
            .child(
                cell(COLUMNS[0].0)
                    .id("recovery-application")
                    .flex()
                    .flex_col()
                    .justify_center()
                    .child(div().min_w_0().truncate().child(data.application.clone()))
                    .child(
                        TextStyle::Caption.apply(
                            div()
                                .min_w_0()
                                .truncate()
                                .text_color(palette.color(C::TextSecondary))
                                .child(data.step.clone()),
                        ),
                    )
                    .tooltip(tooltip_builder(label_tooltip, palette)),
            )
            .child(value_cell(
                "recovery-journal",
                1,
                data.journal.label().into(),
                journal_color,
                palette,
            ))
            .child(value_cell(
                "recovery-manifest",
                2,
                manifest,
                C::Text,
                palette,
            ))
            .child(value_cell(
                "recovery-restore",
                3,
                data.restore.label().into(),
                C::Text,
                palette,
            ))
            .child(
                cell(COLUMNS[4].0)
                    .id("recovery-reasons")
                    .text_color(palette.color(C::Warning))
                    .truncate()
                    .child(reasons)
                    .tooltip(tooltip_builder(reasons_tooltip, palette)),
            )
            .child(value_cell(
                "recovery-intent-at",
                5,
                data.intent_at.clone(),
                C::TextSecondary,
                palette,
            )),
    )
}
