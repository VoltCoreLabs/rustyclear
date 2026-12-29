use std::ops::Range;

use gpui::{
    App, Div, Pixels, ScrollHandle, SharedString, Stateful, UniformListScrollHandle, Window, div,
    prelude::*, px, uniform_list,
};

use crate::{
    assets::{IconName, IconSize, icon},
    components::programs::tooltip_builder,
    theme::{ColorRole as C, Palette, Radius, Spacing, TextStyle, geometry},
};

use super::{PACKAGE_ROW_LIMIT, PackageRowData, notice, status_label, status_role};

const MARKER_WIDTH: f32 = 8.;
const COLUMNS: [(f32, &str); 7] = [
    (295., "Пакет / издатель"),
    (118., "Версия"),
    (110., "Архитектура"),
    (176., "Область при наблюдении"),
    (184., "Признаки"),
    (160., "Защита"),
    (184., "Состояние по API"),
];

fn table_width() -> Pixels {
    px(MARKER_WIDTH + 4. + COLUMNS.iter().map(|(width, _)| width).sum::<f32>())
}

/// Actual scoped current-user catalogue rows and fixed header. The owning
/// screen supplies a bounded height and filtered visible range.
pub fn package_table(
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
            "В текущем представлении нет записей пакетов",
            "Проверьте фактическое состояние наблюдения, покрытие и фильтры. Это не подтверждает отсутствие установленных пакетов во всех профилях или приобретений Store.",
            false,palette,
        ));
    }
    panel
        .when(count > PACKAGE_ROW_LIMIT, |this| {
            this.child(notice(
                "Список отображён частично",
                format!("Показано {} из {count} записей.", PACKAGE_ROW_LIMIT),
                true,
                palette,
            ))
        })
        .child(
            div()
                .id("packages-horizontal")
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
                            uniform_list("packages-list", count.min(PACKAGE_ROW_LIMIT), processor)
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
                    .id(("package-header", index))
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

/// Inspect only, and passive while the owner is retaining noninteractive rows
/// during an actual refresh. No action on package files or deployment.
pub fn package_row(
    data: &PackageRowData,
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
    let publisher: SharedString = data
        .publisher
        .clone()
        .unwrap_or_else(|| "Издатель не получен".into());
    let name_tooltip: SharedString = format!("{}\n{}", data.name, publisher).into();
    let protection_label = data.protection_label();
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
                    .id("package-name")
                    .flex()
                    .flex_col()
                    .justify_center()
                    .child(div().min_w_0().truncate().child(data.name.clone()))
                    .child(
                        TextStyle::Caption.apply(
                            div()
                                .min_w_0()
                                .truncate()
                                .text_color(palette.color(C::TextSecondary))
                                .child(publisher),
                        ),
                    )
                    .tooltip(tooltip_builder(name_tooltip, palette)),
            )
            .child(value_cell(
                "package-version",
                1,
                data.version.clone(),
                C::Text,
                palette,
            ))
            .child(value_cell(
                "package-architecture",
                2,
                data.architecture.clone(),
                C::Text,
                palette,
            ))
            .child(value_cell(
                "package-scope",
                3,
                "Текущий пользователь".into(),
                C::TextSecondary,
                palette,
            ))
            .child(value_cell(
                "package-flags",
                4,
                data.flag_summary(),
                C::Text,
                palette,
            ))
            .child(
                cell(COLUMNS[5].0)
                    .id("package-protection")
                    .flex()
                    .items_center()
                    .gap(Spacing::S4.px())
                    .child(icon(
                        if data.protected {
                            IconName::Protected
                        } else {
                            IconName::Warning
                        },
                        IconSize::Small,
                        palette.color(if data.protected { C::Info } else { C::Warning }),
                    ))
                    .child(div().flex_1().min_w_0().truncate().child(protection_label))
                    .tooltip(tooltip_builder(protection_label.into(), palette)),
            )
            .child(value_cell(
                "package-api-state",
                6,
                status_label(data.status_ok).into(),
                status_role(data.status_ok),
                palette,
            )),
    )
}
