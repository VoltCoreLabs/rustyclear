use std::{ops::Range, rc::Rc};

use gpui::{
    App, AppContext, Div, Font, IntoElement, MouseButton, ScrollHandle, SharedString, Stateful,
    Transformation, UniformListScrollHandle, Window, div, prelude::*, px, radians, uniform_list,
};

use super::{
    ActivateSort, ProgramColumn, ProgramColumns, ProgramResizeEvent, ProgramRowData,
    ProgramRowEvent, ProgramRowState, ProgramSort, SORT_KEY_CONTEXT,
};
use crate::{
    assets::{IconName, IconSize, icon},
    theme::{ColorRole as C, Density, Palette, Radius, Spacing, TextStyle, geometry},
};

/// A vertically fixed header and virtualized body share one horizontal
/// scroller. The owner must provide a bounded height, not a growing page.
pub fn programs_table(
    columns: &ProgramColumns,
    header: Div,
    visible_count: usize,
    scroll: UniformListScrollHandle,
    horizontal: ScrollHandle,
    processor: impl Fn(Range<usize>, &mut Window, &mut App) -> Vec<Stateful<Div>> + 'static,
    palette: Palette,
) -> Div {
    div()
        .flex_1()
        .min_h_0()
        .min_w_0()
        .flex()
        .flex_col()
        .border_1()
        .rounded(Radius::Panel.px())
        .border_color(palette.color(C::Border))
        .bg(palette.color(C::Surface))
        .child(
            div()
                .id("programs-horizontal")
                .flex_1()
                .min_h_0()
                .min_w_0()
                .overflow_x_scroll()
                .track_scroll(&horizontal)
                .child(
                    div()
                        .w(columns.total_width())
                        .h_full()
                        .flex()
                        .flex_col()
                        .child(header)
                        .child(
                            uniform_list("programs-items", visible_count, processor)
                                .flex_1()
                                .min_h_0()
                                .w_full()
                                .track_scroll(scroll),
                        ),
                ),
        )
}

pub fn program_header(
    columns: &ProgramColumns,
    sort: ProgramSort,
    palette: Palette,
    on_sort: impl Fn(ProgramColumn, &mut Window, &mut App) + 'static,
    on_resize: impl Fn(ProgramResizeEvent, &mut Window, &mut App) + 'static,
) -> Div {
    let on_sort = Rc::new(on_sort);
    let on_resize = Rc::new(on_resize);
    let clear = palette.color(C::Window).opacity(0.);
    TextStyle::Table.apply(
        div()
            .h(px(geometry::TABLE_HEADER_HEIGHT))
            .w(columns.total_width())
            .flex_shrink_0()
            .flex()
            .items_center()
            .bg(palette.color(C::SurfaceSubtle))
            .text_color(palette.color(C::TextSecondary))
            .border_2()
            .border_color(clear)
            .child(div().w(px(ProgramColumns::CHECKBOX)).flex_none())
            .children(
                ProgramColumn::ALL
                    .into_iter()
                    .filter(|&column| columns.is_visible(column))
                    .map(|column| {
                        let active = column == sort.column;
                        let label = column.label();
                        let color = palette.color(if active {
                            C::AccentText
                        } else {
                            C::TextSecondary
                        });
                        let arrow = icon(IconName::ChevronDown, IconSize::Inline, color);
                        let arrow = if sort.descending {
                            arrow
                        } else {
                            arrow.with_transformation(Transformation::rotate(radians(
                                std::f32::consts::PI,
                            )))
                        };
                        let tooltip = if active {
                            format!(
                                "{label} · {}",
                                if sort.descending {
                                    "по убыванию"
                                } else {
                                    "по возрастанию"
                                }
                            )
                        } else {
                            format!("Сортировать: {label}")
                        };
                        let handler = on_sort.clone();
                        let keyboard = on_sort.clone();
                        let focus = palette.color(C::Focus);
                        // Sort and resize are siblings. A divider press cannot sort.
                        div()
                            .id(("column-header", column.index()))
                            .w(columns.width(column))
                            .h_full()
                            .flex_none()
                            .flex()
                            .items_center()
                            .child(
                                div()
                                    .id("sort-column")
                                    .flex_1()
                                    .min_w_0()
                                    .h_full()
                                    .flex()
                                    .items_center()
                                    .gap(Spacing::S4.px())
                                    .px(Spacing::S8.px())
                                    .rounded(Radius::Small.px())
                                    .border_2()
                                    .border_color(clear)
                                    .text_color(color)
                                    .focusable()
                                    .tab_stop(true)
                                    .key_context(SORT_KEY_CONTEXT)
                                    .on_action(move |_: &ActivateSort, window, cx| {
                                        cx.stop_propagation();
                                        keyboard(column, window, cx);
                                    })
                                    .cursor_pointer()
                                    .focus(move |style| style.border_color(focus))
                                    .hover(move |style| style.bg(palette.color(C::SurfaceHover)))
                                    .child(div().flex_1().min_w_0().truncate().child(label))
                                    .when(active, |cell| cell.child(arrow))
                                    .tooltip(tooltip_builder(tooltip.into(), palette))
                                    .on_click(move |_, window, cx| handler(column, window, cx)),
                            )
                            .child(super::resize::column_grip(
                                column,
                                palette,
                                on_resize.clone(),
                            ))
                    }),
            )
            .child(div().w(px(ProgramColumns::DETAILS)).flex_none()),
    )
}

pub fn program_row(
    data: &ProgramRowData,
    columns: &ProgramColumns,
    state: ProgramRowState,
    palette: Palette,
    on_event: impl Fn(ProgramRowEvent, &mut Window, &mut App) + 'static,
) -> Stateful<Div> {
    let action = Rc::new(on_event);
    let row_action = action.clone();
    let toggle = action.clone();
    let context = action.clone();
    let details = action;
    let fill = palette.color(if state.selected {
        C::AccentSoft
    } else {
        C::Surface
    });
    let focus = palette
        .color(if state.focused { C::Focus } else { C::Window })
        .opacity(if state.focused { 1. } else { 0. });
    let hover = palette.color(if state.selected {
        C::AccentSoft
    } else {
        C::SurfaceHover
    });
    let pressed = palette.color(if state.selected {
        C::AccentSoft
    } else {
        C::SurfacePressed
    });

    TextStyle::Table.apply(
        div()
            .id(data.key.clone())
            .w(columns.total_width())
            .h(state.density.table_row_height())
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
            .on_mouse_down(MouseButton::Right, move |event, window, cx| {
                cx.stop_propagation();
                context(
                    ProgramRowEvent::ContextMenu { at: event.position },
                    window,
                    cx,
                );
            })
            .on_click(move |event, window, cx| {
                let modifiers = event.modifiers();
                row_action(
                    ProgramRowEvent::Click {
                        ctrl: modifiers.control,
                        shift: modifiers.shift,
                        double_click: event.click_count() >= 2,
                    },
                    window,
                    cx,
                );
            })
            .child(
                div()
                    .id("checkbox")
                    .w(px(ProgramColumns::CHECKBOX))
                    .h_full()
                    .flex_none()
                    .flex()
                    .items_center()
                    .justify_center()
                    .cursor_pointer()
                    .tooltip(tooltip_builder(
                        if state.selected {
                            "Снять выбор".into()
                        } else {
                            "Выбрать приложение".into()
                        },
                        palette,
                    ))
                    .on_click(move |_, window, cx| {
                        cx.stop_propagation();
                        toggle(ProgramRowEvent::Toggle, window, cx);
                    })
                    .child(checkbox(state.selected, palette)),
            )
            .child(name_cell(
                data,
                columns.width(ProgramColumn::Name),
                state.density,
                palette,
            ))
            .when(columns.is_visible(ProgramColumn::Version), |row| {
                row.child(value_cell(
                    "version",
                    &data.version,
                    columns.width(ProgramColumn::Version),
                    false,
                    palette,
                ))
            })
            .when(columns.is_visible(ProgramColumn::Kind), |row| {
                row.child(value_cell(
                    "kind",
                    &data.kind,
                    columns.width(ProgramColumn::Kind),
                    false,
                    palette,
                ))
            })
            .when(columns.is_visible(ProgramColumn::Size), |row| {
                row.child(value_cell(
                    "size",
                    &data.size,
                    columns.width(ProgramColumn::Size),
                    true,
                    palette,
                ))
            })
            .when(columns.is_visible(ProgramColumn::Date), |row| {
                row.child(value_cell(
                    "date",
                    &data.date,
                    columns.width(ProgramColumn::Date),
                    false,
                    palette,
                ))
            })
            .when(columns.is_visible(ProgramColumn::Scope), |row| {
                row.child(value_cell(
                    "scope",
                    &data.scope,
                    columns.width(ProgramColumn::Scope),
                    false,
                    palette,
                ))
            })
            .child(
                div()
                    .id("details")
                    .w(px(ProgramColumns::DETAILS))
                    .h_full()
                    .flex_none()
                    .flex()
                    .items_center()
                    .justify_center()
                    .cursor_pointer()
                    .tooltip(tooltip_builder(
                        "Открыть сведения о программе".into(),
                        palette,
                    ))
                    .on_click(move |_, window, cx| {
                        cx.stop_propagation();
                        details(ProgramRowEvent::Details, window, cx);
                    })
                    .child(icon(
                        IconName::Info,
                        IconSize::Toolbar,
                        palette.color(C::TextSecondary),
                    )),
            ),
    )
}

fn checkbox(selected: bool, palette: Palette) -> Div {
    // The checked state changes geometry as well as color.
    div()
        .size(px(18.))
        .flex()
        .items_center()
        .justify_center()
        .rounded(Radius::Small.px())
        .border_1()
        .border_color(palette.color(C::TextMuted))
        .bg(palette.color(C::Surface))
        .when(selected, |box_| {
            box_.child(
                div()
                    .size(px(10.))
                    .rounded(px(2.))
                    .bg(palette.color(C::Accent)),
            )
        })
}

fn name_cell(
    data: &ProgramRowData,
    width: gpui::Pixels,
    density: Density,
    palette: Palette,
) -> Stateful<Div> {
    let mut full = data.name.to_string();
    if let Some(publisher) = &data.publisher {
        full.push('\n');
        full.push_str(publisher);
    }
    if let Some(note) = &data.protection_note {
        full.push('\n');
        full.push_str(note);
    }
    let secondary = data
        .protection_note
        .clone()
        .or_else(|| data.publisher.clone());
    let text = if density == Density::Compact {
        div()
            .flex_1()
            .min_w_0()
            .flex()
            .items_center()
            .gap(Spacing::S4.px())
            .child(div().flex_1().min_w_0().truncate().child(data.name.clone()))
            .when_some(data.protection_note.clone(), |cell, note| {
                cell.child(
                    TextStyle::Caption.apply(
                        div()
                            .max_w(px(96.))
                            .truncate()
                            .text_color(palette.color(C::TextSecondary))
                            .child(note),
                    ),
                )
            })
    } else {
        div()
            .flex_1()
            .min_w_0()
            .flex()
            .flex_col()
            .child(div().truncate().child(data.name.clone()))
            .when_some(secondary, |cell, caption| {
                cell.child(
                    TextStyle::Caption.apply(
                        div()
                            .text_color(palette.color(C::TextSecondary))
                            .truncate()
                            .child(caption),
                    ),
                )
            })
    };
    div()
        .id("app-name")
        .w(width)
        .flex_none()
        .flex()
        .items_center()
        .gap(Spacing::S8.px())
        .px(Spacing::S8.px())
        .tooltip(tooltip_builder(full.into(), palette))
        .child(super::icons::program_icon(&data.icon, 24., palette))
        .when(data.protection_note.is_some(), |cell| {
            cell.child(icon(
                IconName::Warning,
                IconSize::Small,
                palette.color(C::TextSecondary),
            ))
        })
        .child(text)
}

fn value_cell(
    id: &'static str,
    value: &SharedString,
    width: gpui::Pixels,
    right: bool,
    palette: Palette,
) -> Stateful<Div> {
    div()
        .id(id)
        .w(width)
        .flex_none()
        .px(Spacing::S8.px())
        .when(right, |cell| cell.text_right())
        .truncate()
        .child(value.clone())
        .tooltip(tooltip_builder(value.clone(), palette))
}

pub(crate) fn tooltip_builder(
    label: SharedString,
    palette: Palette,
) -> impl Fn(&mut Window, &mut App) -> gpui::AnyView + 'static {
    move |window, cx| {
        let font = window.text_style().font();
        cx.new(|_| TableTooltip {
            label: label.clone(),
            palette,
            font,
        })
        .into()
    }
}

struct TableTooltip {
    label: SharedString,
    palette: Palette,
    font: Font,
}

impl Render for TableTooltip {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        TextStyle::Caption.apply(
            div()
                .max_w(px(320.))
                .font(self.font.clone())
                .whitespace_normal()
                .p(Spacing::S8.px())
                .border_1()
                .rounded(Radius::Control.px())
                .border_color(self.palette.color(C::Border))
                .bg(self.palette.color(C::Surface))
                .text_color(self.palette.color(C::Text))
                .child(self.label.clone()),
        )
    }
}
