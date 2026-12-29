use std::ops::Range;

use gpui::{
    App, Div, Pixels, ScrollHandle, SharedString, Stateful, UniformListScrollHandle, Window, div,
    prelude::*, px, uniform_list,
};

use crate::theme::{ColorRole as C, Palette, Radius, Spacing, TextStyle, geometry};

use super::super::notice;
use super::{MSI_COMPONENT_ROW_LIMIT, MsiComponentRowData};
use crate::components::programs::tooltip_builder;

const MARKER_WIDTH: f32 = 8.;
const COLUMNS: [(f32, &str); 7] = [
    (305., "Компонент MSI"),
    (190., "Проверка ключевого пути"),
    (126., "Выбранный клиент"),
    (132., "Известные другие"),
    (136., "Неизвестные клиенты"),
    (126., "Покрытие клиентов"),
    (156., "Файл отчёта"),
];

fn table_width() -> Pixels {
    px(MARKER_WIDTH + 4. + COLUMNS.iter().map(|(width, _)| width).sum::<f32>())
}

/// Fixed header and actual uniform-list virtualization. The owner supplies a
/// bounded height, filtered range, and stable focus/navigation state.
pub fn msi_components_table(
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
            "В текущем представлении нет компонентов MSI",
            "Проверьте фактическое покрытие и фильтры. Пустой список не подтверждает отсутствие зарегистрированных компонентов.",
            false,
            palette,
        ));
    }
    panel
        .when(count > MSI_COMPONENT_ROW_LIMIT, |this| {
            this.child(notice(
                "Список отображён частично",
                format!(
                    "Показано {} из {count} компонентов.",
                    MSI_COMPONENT_ROW_LIMIT
                ),
                true,
                palette,
            ))
        })
        .child(
            div()
                .id("msi-components-horizontal")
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
                                "msi-components-list",
                                count.min(MSI_COMPONENT_ROW_LIMIT),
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
                    .id(("msi-component-header", index))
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

/// Inspect only. No checkbox, foreign identifier or execution/mutation action;
/// the owner binds displayed index to current report generation/component ID.
pub fn msi_component_row(
    data: &MsiComponentRowData,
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
    let tooltip: SharedString = if let Some(outcome) = data.registry_context {
        format!(
            "{}\nРеестр: {}\nОткрыть сведения о регистрациях компонента",
            data.title,
            outcome.label()
        )
        .into()
    } else {
        format!("{}\nОткрыть сведения о регистрациях компонента", data.title).into()
    };
    let mut component_cell = cell(COLUMNS[0].0)
        .id("msi-component")
        .flex()
        .flex_col()
        .justify_center()
        .child(div().min_w_0().truncate().child(data.title.clone()));
    if let Some(outcome) = data.registry_context {
        component_cell = component_cell.child(
            TextStyle::Caption.apply(
                div()
                    .min_w_0()
                    .truncate()
                    .text_color(palette.color(outcome.role()))
                    .child(format!("Реестр: {}", outcome.label())),
            ),
        );
    }
    let component_cell = component_cell.tooltip(tooltip_builder(tooltip, palette));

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
            .child(component_cell)
            .child(value_cell(
                "key-path-status",
                1,
                data.key_path.label().into(),
                C::Text,
                false,
                palette,
            ))
            .child(value_cell(
                "selected-clients",
                2,
                data.selected_clients.to_string().into(),
                C::Text,
                true,
                palette,
            ))
            .child(value_cell(
                "known-clients",
                3,
                data.known_clients.to_string().into(),
                C::Text,
                true,
                palette,
            ))
            .child(value_cell(
                "unknown-clients",
                4,
                data.unknown_clients.to_string().into(),
                if data.unknown_clients > 0 {
                    C::Warning
                } else {
                    C::Text
                },
                true,
                palette,
            ))
            .child(value_cell(
                "client-coverage",
                5,
                (if data.partial {
                    "Неполное"
                } else {
                    "В пределах проверки"
                })
                .into(),
                if data.partial {
                    C::Warning
                } else {
                    C::TextSecondary
                },
                false,
                palette,
            ))
            .child(value_cell(
                "file-link",
                6,
                (if data.file_linked {
                    "Сопоставлен"
                } else {
                    "Не сопоставлен"
                })
                .into(),
                C::TextSecondary,
                false,
                palette,
            )),
    )
}
