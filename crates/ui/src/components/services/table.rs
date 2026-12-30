//! Native bounded uniform-list catalogue. Rows are inspect-only, not service
//! action controls. Config is deliberately absent from the initial catalogue.
use super::{SERVICE_ROW_LIMIT, ServiceRowData, notice};
use crate::{
    components::programs::tooltip_builder,
    theme::{ColorRole as C, Palette, Radius, Spacing, TextStyle, geometry},
};
use gpui::{
    App, Div, Pixels, ScrollHandle, SharedString, Stateful, UniformListScrollHandle, Window, div,
    prelude::*, px, uniform_list,
};
use std::ops::Range;

const MARKER_WIDTH: f32 = 8.;
const COLUMNS: [(f32, &str); 5] = [
    (260., "Отображаемое имя"),
    (220., "Точный ключ SCM"),
    (190., "Тип службы"),
    (190., "Состояние при наблюдении"),
    (180., "Защита / управление"),
];
fn table_width() -> Pixels {
    px(MARKER_WIDTH + 4. + COLUMNS.iter().map(|(width, _)| width).sum::<f32>())
}
fn cell(width: f32) -> Div {
    div()
        .w(px(width))
        .flex_none()
        .min_w_0()
        .px(Spacing::S8.px())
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
                    .id(("service-header", index))
                    .truncate()
                    .child(*label)
                    .tooltip(tooltip_builder((*label).into(), palette))
            })),
    )
}

pub fn service_table(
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
        return panel.child(notice("В текущем представлении нет строк служб","Это может быть пустая выборка или результат фильтра; отсутствие строк не означает отсутствие служб компьютера. Проверьте фактический статус каталога.",false,palette));
    }
    panel
        .when(count > SERVICE_ROW_LIMIT, |this| {
            this.child(notice(
                "Список отображён частично",
                format!("Показано {} из {count} записей.", SERVICE_ROW_LIMIT),
                true,
                palette,
            ))
        })
        .child(
            div()
                .id("service-catalogue-horizontal")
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
                                "service-catalogue-list",
                                count.min(SERVICE_ROW_LIMIT),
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

fn value_cell(index: usize, value: SharedString, role: C, palette: Palette) -> Stateful<Div> {
    cell(COLUMNS[index].0)
        .id(("service-cell", index))
        .text_color(palette.color(role))
        .truncate()
        .child(value.clone())
        .tooltip(tooltip_builder(value, palette))
}

pub fn service_row(
    data: &ServiceRowData,
    index: usize,
    focused: bool,
    selected: bool,
    palette: Palette,
    interactive: bool,
    on_inspect: impl Fn(usize, &mut Window, &mut App) + 'static,
) -> Stateful<Div> {
    let key = data.safe_key();
    let display = data.safe_display();
    let interactive = interactive && key.is_some();
    let selected = selected && interactive;
    let focus_visible = focused && interactive;
    let focus = palette
        .color(if focus_visible { C::Focus } else { C::Window })
        .opacity(if focus_visible { 1. } else { 0. });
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
            .child(value_cell(
                0,
                display.cloned().unwrap_or_else(|| "Имя не получено".into()),
                if display.is_some() {
                    C::Text
                } else {
                    C::TextSecondary
                },
                palette,
            ))
            .child(value_cell(
                1,
                key.cloned()
                    .unwrap_or_else(|| "Ключ не отображается".into()),
                if key.is_some() { C::Text } else { C::Warning },
                palette,
            ))
            .child(value_cell(2, data.kind.label().into(), C::Text, palette))
            .child(value_cell(
                3,
                data.state.label().into(),
                data.state.role(),
                palette,
            ))
            .child(value_cell(
                4,
                "Не подтверждена · только чтение".into(),
                C::Warning,
                palette,
            )),
    )
}
