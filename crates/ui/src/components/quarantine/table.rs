use std::ops::Range;

use gpui::{
    App, Div, Pixels, ScrollHandle, SharedString, Stateful, UniformListScrollHandle, Window, div,
    prelude::*, px, uniform_list,
};

use crate::{
    components::programs::tooltip_builder,
    theme::{ColorRole as C, Palette, Radius, Spacing, TextStyle, geometry},
};

use super::{QUARANTINE_PAGE_LIMIT, QuarantineRowData, byte_label, notice};

const MARKER_WIDTH: f32 = 8.;
const COLUMNS: [(f32, &str); 7] = [
    (265., "Запись / приложение"),
    (115., "Тип объекта"),
    (160., "Статус по журналу"),
    (142., "Ожидаемый объём"),
    (142., "Байты по квитанции"),
    (190., "Дата записи"),
    (200., "Срок хранения"),
];

fn table_width() -> Pixels {
    px(MARKER_WIDTH + 4. + COLUMNS.iter().map(|(width, _)| width).sum::<f32>())
}

/// Actual bounded page, not the catalogue total. The owning screen provides
/// pagination, load/error state and exact selection. Rows inspect only.
pub fn quarantine_table(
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
            "В текущей странице нет записей карантина",
            "Отсутствие записей не доказывает существование или отсутствие резервных файлов вне локального учёта. См. фактическое состояние загрузки и сверки.",
            false,
            palette,
        ));
    }
    panel
        .when(count > QUARANTINE_PAGE_LIMIT, |this| {
            this.child(notice(
                "Страница отображена частично",
                format!(
                    "Показано {} из {count} записей страницы.",
                    QUARANTINE_PAGE_LIMIT
                ),
                true,
                palette,
            ))
        })
        .child(
            div()
                .id("quarantine-horizontal")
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
                                "quarantine-list",
                                count.min(QUARANTINE_PAGE_LIMIT),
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
                    .id(("quarantine-header", index))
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
    right: bool,
    palette: Palette,
) -> Stateful<Div> {
    cell(COLUMNS[column].0)
        .id(key)
        .text_color(palette.color(role))
        .when(right, |this| this.text_right())
        .truncate()
        .child(value.clone())
        .tooltip(tooltip_builder(value, palette))
}

/// Row actions only inspect the current record; passive old rows cannot
/// masquerade as interactive controls while the catalogue is refreshing.
pub fn quarantine_row(
    data: &QuarantineRowData,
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
    let title_tooltip: SharedString = format!("{}\n{}", data.title, data.application).into();
    let recorded = data
        .recorded_bytes
        .map_or_else(|| "Не записано".into(), byte_label);
    let status_caption = match (data.journal_unresolved, data.restore_unresolved) {
        (true, true) => Some("Журнал и копия требуют сверки"),
        (true, false) => Some("Журнал требует сверки"),
        (false, true) => Some("Отдельная копия требует сверки"),
        (false, false) if data.known_no_new_copy() => Some("Резерв сохранён · без квитанции"),
        (false, false) => None,
    };
    let mut status_tooltip = data.presentation_status().to_owned();
    if data.known_no_new_copy() {
        status_tooltip.push_str("\nИзвестный итог без создания новой копии; квитанция не записана, резерв сохраняется. Это не активная проверка.");
    }
    if data.journal_unresolved {
        status_tooltip.push_str("\nЖурнал резервирования требует сверки");
    }
    if data.restore_unresolved {
        status_tooltip.push_str("\nШаг отдельной копии требует сверки");
    }
    let status_tooltip: SharedString = status_tooltip.into();
    let mut status_cell = cell(COLUMNS[2].0)
        .id("quarantine-status")
        .flex()
        .flex_col()
        .justify_center()
        .child(
            div()
                .min_w_0()
                .truncate()
                .text_color(palette.color(data.presentation_status_role()))
                .child(data.presentation_status()),
        );
    if let Some(caption) = status_caption {
        status_cell = status_cell.child(
            TextStyle::Caption.apply(
                div()
                    .min_w_0()
                    .truncate()
                    .text_color(palette.color(
                        if data.journal_unresolved || data.restore_unresolved {
                            C::Warning
                        } else {
                            C::TextSecondary
                        },
                    ))
                    .child(caption),
            ),
        );
    }
    let status_cell = status_cell.tooltip(tooltip_builder(status_tooltip, palette));
    let expiry_tooltip: SharedString = format!(
        "{} · {}\n{}",
        data.retention.label(),
        data.presentation_expiry(),
        data.expires_at
            .as_ref()
            .map_or("Дата не указана", |date| date.as_ref())
    )
    .into();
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
                    .id("quarantine-title")
                    .flex()
                    .flex_col()
                    .justify_center()
                    .child(div().min_w_0().truncate().child(data.title.clone()))
                    .child(
                        TextStyle::Caption.apply(
                            div()
                                .min_w_0()
                                .truncate()
                                .text_color(palette.color(C::TextSecondary))
                                .child(data.application.clone()),
                        ),
                    )
                    .tooltip(tooltip_builder(title_tooltip, palette)),
            )
            .child(value_cell(
                "quarantine-kind",
                1,
                data.kind.label().into(),
                C::Text,
                false,
                palette,
            ))
            .child(status_cell)
            .child(value_cell(
                "quarantine-expected",
                3,
                byte_label(data.expected_bytes),
                C::Text,
                true,
                palette,
            ))
            .child(value_cell(
                "quarantine-recorded",
                4,
                recorded,
                if data.recorded_bytes.is_some() {
                    C::Text
                } else {
                    C::TextSecondary
                },
                true,
                palette,
            ))
            .child(value_cell(
                "quarantine-created",
                5,
                data.created_at.clone(),
                C::TextSecondary,
                false,
                palette,
            ))
            .child(
                cell(COLUMNS[6].0)
                    .id("quarantine-expiry")
                    .flex()
                    .flex_col()
                    .justify_center()
                    .child(div().min_w_0().truncate().child(data.retention.label()))
                    .child(
                        TextStyle::Caption.apply(
                            div()
                                .min_w_0()
                                .truncate()
                                .text_color(palette.color(data.expiry.role()))
                                .child(data.presentation_expiry()),
                        ),
                    )
                    .tooltip(tooltip_builder(expiry_tooltip, palette)),
            ),
    )
}
