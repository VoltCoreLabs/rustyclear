use std::ops::Range;

use gpui::{
    App, Div, Pixels, ScrollHandle, SharedString, Stateful, UniformListScrollHandle, Window, div,
    prelude::*, px, uniform_list,
};

use crate::{
    components::programs::tooltip_builder,
    theme::{ColorRole as C, Palette, Radius, Spacing, TextStyle, geometry},
};

use super::{PORTABLE_CATALOG_LIMIT, PortableCatalogRowData, PortableLatestAttempt, notice};

const MARKER_WIDTH: f32 = 8.;
const COLUMNS: [(f32, &str); 8] = [
    (300., "Выбранный путь"),
    (104., "Тип"),
    (116., "Диск"),
    (150., "Покрытие"),
    (130., "Логическая сумма"),
    (130., "Выделенная сумма"),
    (205., "Время наблюдения"),
    (230., "Последняя попытка"),
];

fn table_width() -> Pixels {
    px(MARKER_WIDTH + 4. + COLUMNS.iter().map(|(width, _)| width).sum::<f32>())
}

/// Actual bounded catalogue, shared fixed header and virtualized body.
/// Inspect-only row callback; all file reads and local catalogue actions are
/// owned by the screen and never executed by this presentation component.
pub fn portable_catalog_table(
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
            "В текущем представлении нет записей Portable",
            "Добавление начинается с ручного выбора папки или EXE и отдельного предпросмотра метаданных. Это не автоматический поиск установленного ПО.",
            false,
            palette,
        ));
    }
    panel
        .when(count > PORTABLE_CATALOG_LIMIT, |this| {
            this.child(notice(
                "Список отображён частично",
                format!("Показано {} из {count} записей.", PORTABLE_CATALOG_LIMIT),
                true,
                palette,
            ))
        })
        .child(
            div()
                .id("portable-catalog-horizontal")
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
                                "portable-catalog-list",
                                count.min(PORTABLE_CATALOG_LIMIT),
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
                    .id(("portable-catalog-header", index))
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

pub fn portable_catalog_row(
    data: &PortableCatalogRowData,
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
    let coverage = data.coverage;
    let stale = data.latest.stale();
    let coverage_label: SharedString = if stale {
        format!("Устарело · {}", coverage.status.label()).into()
    } else {
        coverage.status.label().into()
    };
    let (attempt_label, attempt_color): (&'static str, C) = match data.latest {
        PortableLatestAttempt::LastCheckSucceeded => ("Наблюдение принято", C::Info),
        PortableLatestAttempt::Failed(error) => (error.label(), C::Warning),
    };
    let path_tooltip: SharedString =
        format!("{}\nРучной выбор; установка не подтверждена", data.path).into();
    let attempt_tooltip: SharedString = format!("{}\n{attempt_label}", data.last_checked).into();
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
                    .id("portable-path")
                    .flex()
                    .flex_col()
                    .justify_center()
                    .child(div().min_w_0().truncate().child(data.path.clone()))
                    .child(
                        TextStyle::Caption.apply(
                            div()
                                .min_w_0()
                                .truncate()
                                .text_color(palette.color(C::TextSecondary))
                                .child("Ручной выбор · не подтверждена установка"),
                        ),
                    )
                    .tooltip(tooltip_builder(path_tooltip, palette)),
            )
            .child(value_cell(
                "portable-kind",
                1,
                data.kind.label().into(),
                C::Text,
                false,
                palette,
            ))
            .child(value_cell(
                "portable-drive",
                2,
                data.drive.clone(),
                C::Text,
                false,
                palette,
            ))
            .child(value_cell(
                "portable-coverage",
                3,
                coverage_label,
                if stale {
                    C::Warning
                } else {
                    coverage.status.color()
                },
                false,
                palette,
            ))
            .child(size_cell(
                "portable-logical",
                4,
                coverage.size_label(coverage.logical_bytes, false),
                stale,
                palette,
            ))
            .child(size_cell(
                "portable-allocated",
                5,
                coverage.size_label(coverage.allocated_bytes, false),
                stale,
                palette,
            ))
            .child(value_cell(
                "portable-observed-at",
                6,
                data.observed_at.clone(),
                if stale { C::Warning } else { C::TextSecondary },
                false,
                palette,
            ))
            .child(
                cell(COLUMNS[7].0)
                    .id("portable-last-checked")
                    .flex()
                    .flex_col()
                    .justify_center()
                    .child(div().min_w_0().truncate().child(data.last_checked.clone()))
                    .child(
                        TextStyle::Caption.apply(
                            div()
                                .min_w_0()
                                .truncate()
                                .text_color(palette.color(attempt_color))
                                .child(attempt_label),
                        ),
                    )
                    .tooltip(tooltip_builder(attempt_tooltip, palette)),
            ),
    )
}

fn size_cell(
    key: &'static str,
    column: usize,
    value: SharedString,
    stale: bool,
    palette: Palette,
) -> Stateful<Div> {
    let detail: SharedString = format!(
        "{} · {}",
        value,
        if stale {
            "Сумма прежнего наблюдения, не полный размер"
        } else {
            "Известная сумма принятых прямых файлов, не полный размер и не освобождаемое место"
        }
    )
    .into();
    let label: SharedString = if stale {
        format!("{value} · пред.").into()
    } else {
        value
    };
    cell(COLUMNS[column].0)
        .id(key)
        .text_right()
        .text_color(palette.color(if stale { C::Warning } else { C::Text }))
        .truncate()
        .child(label)
        .tooltip(tooltip_builder(detail, palette))
}
