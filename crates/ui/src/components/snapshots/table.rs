//! Fixed headers and native uniform-list virtualization shared by the snapshot
//! chooser and diff. All rows are inspect-only; role selection is external.

use std::ops::Range;

use gpui::{
    App, Div, ElementId, Pixels, ScrollHandle, SharedString, Stateful, UniformListScrollHandle,
    Window, div, prelude::*, px, uniform_list,
};

use crate::{
    components::programs::tooltip_builder,
    theme::{ColorRole as C, Palette, Radius, Spacing, TextStyle, geometry},
};

use super::notice;

const MARKER_WIDTH: f32 = 8.;

pub(in crate::components) struct TableSpec {
    pub horizontal_id: &'static str,
    pub list_id: &'static str,
    pub columns: &'static [(f32, &'static str)],
    pub limit: usize,
    pub empty_title: &'static str,
    pub empty_detail: &'static str,
}

impl TableSpec {
    fn width(&self) -> Pixels {
        px(MARKER_WIDTH + 4. + self.columns.iter().map(|(width, _)| width).sum::<f32>())
    }
}

pub(in crate::components) fn virtual_table(
    spec: &'static TableSpec,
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
        return panel.child(notice(spec.empty_title, spec.empty_detail, false, palette));
    }
    panel
        .when(count > spec.limit, |this| {
            this.child(notice(
                "Список отображён частично",
                format!("Показано {} из {count} записей.", spec.limit),
                true,
                palette,
            ))
        })
        .child(
            div()
                .id(spec.horizontal_id)
                .min_w_0()
                .min_h_0()
                .flex_1()
                .overflow_x_scroll()
                .track_scroll(&horizontal)
                .child(
                    div()
                        .w(spec.width())
                        .h_full()
                        .flex()
                        .flex_col()
                        .child(header(spec, palette))
                        .child(
                            uniform_list(spec.list_id, count.min(spec.limit), processor)
                                .flex_1()
                                .min_h_0()
                                .w_full()
                                .track_scroll(scroll),
                        ),
                ),
        )
}

fn cell(width: f32) -> Div {
    div()
        .w(px(width))
        .flex_none()
        .min_w_0()
        .px(Spacing::S8.px())
}

fn header(spec: &TableSpec, palette: Palette) -> Div {
    TextStyle::Table.apply(
        div()
            .w(spec.width())
            .h(px(geometry::TABLE_HEADER_HEIGHT))
            .flex_shrink_0()
            .flex()
            .items_center()
            .bg(palette.color(C::SurfaceSubtle))
            .text_color(palette.color(C::TextSecondary))
            .border_2()
            .border_color(palette.color(C::Window).opacity(0.))
            .child(div().w(px(MARKER_WIDTH)).flex_none())
            .children(
                spec.columns
                    .iter()
                    .enumerate()
                    .map(|(index, (width, label))| {
                        cell(*width)
                            .id(("snapshot-header", index))
                            .truncate()
                            .child(*label)
                            .tooltip(tooltip_builder((*label).into(), palette))
                    }),
            ),
    )
}

pub(in crate::components) struct CellData {
    pub value: SharedString,
    pub role: C,
    pub right: bool,
}

impl CellData {
    pub(in crate::components) fn text(value: impl Into<SharedString>) -> Self {
        Self {
            value: value.into(),
            role: C::Text,
            right: false,
        }
    }
    pub(in crate::components) fn role(value: impl Into<SharedString>, role: C) -> Self {
        Self {
            value: value.into(),
            role,
            right: false,
        }
    }
    pub(in crate::components) fn number(value: usize) -> Self {
        Self {
            value: value.to_string().into(),
            role: C::Text,
            right: true,
        }
    }
}

#[derive(Clone, Copy)]
pub(in crate::components) struct RowState {
    pub focused: bool,
    pub selected: bool,
    pub interactive: bool,
}

pub(in crate::components) fn selectable_row(
    spec: &'static TableSpec,
    key: ElementId,
    index: usize,
    state: RowState,
    values: Vec<CellData>,
    palette: Palette,
    on_inspect: impl Fn(usize, &mut Window, &mut App) + 'static,
) -> Stateful<Div> {
    let selected = state.selected && state.interactive;
    let focus_visible = state.focused && state.interactive;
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
        .color(if focus_visible { C::Focus } else { C::Window })
        .opacity(if focus_visible { 1. } else { 0. });
    TextStyle::Table.apply(
        div()
            .id(key)
            .w(spec.width())
            .h(px(geometry::TABLE_ROW_HEIGHT))
            .flex_none()
            .flex()
            .items_center()
            .border_2()
            .border_color(focus)
            .bg(fill)
            .text_color(palette.color(C::Text))
            .when(state.interactive, |this| {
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
            .children(spec.columns.iter().zip(values).enumerate().map(
                |(column, ((width, _), value))| {
                    cell(*width)
                        .id(("snapshot-cell", column))
                        .text_color(palette.color(value.role))
                        .when(value.right, |this| this.text_right())
                        .truncate()
                        .child(value.value.clone())
                        .tooltip(tooltip_builder(value.value, palette))
                },
            )),
    )
}
