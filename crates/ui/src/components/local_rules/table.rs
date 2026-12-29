use std::ops::Range;

use gpui::{
    App, Div, Pixels, ScrollHandle, SharedString, Stateful, UniformListScrollHandle, Window, div,
    prelude::*, px, uniform_list,
};

use crate::{
    components::programs::tooltip_builder,
    theme::{ColorRole as C, Palette, Radius, Spacing, TextStyle, geometry},
};

use super::{LOCAL_RULE_LIST_LIMIT, LocalRuleRowData, notice};

const MARKER_WIDTH: f32 = 8.;
const COLUMNS: [(f32, &str); 5] = [
    (300., "Локальное правило"),
    (145., "Эффект последней версии"),
    (116., "Последняя версия"),
    (116., "Активная версия"),
    (170., "Активный эффект"),
];

fn table_width() -> Pixels {
    px(MARKER_WIDTH + 4. + COLUMNS.iter().map(|(width, _)| width).sum::<f32>())
}

/// Fixed header, actual uniform list and a bounded catalog, with one owner-
/// controlled list focus. Row inspection never activates a rule.
pub fn local_rules_table(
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
            "В текущем представлении нет правил",
            "Правило создаётся только из уже наблюдавшегося допустимого объекта; оно не является разрешением на очистку.",
            false,
            palette,
        ));
    }
    panel
        .when(count > LOCAL_RULE_LIST_LIMIT, |this| {
            this.child(notice(
                "Список отображён частично",
                format!("Показано {} из {count} правил.", LOCAL_RULE_LIST_LIMIT),
                true,
                palette,
            ))
        })
        .child(
            div()
                .id("local-rules-horizontal")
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
                                "local-rules-list",
                                count.min(LOCAL_RULE_LIST_LIMIT),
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
                    .id(("local-rule-header", index))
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

/// Inspect only: click does not save, activate, roll back or deactivate.
/// The owner resolves the rendered index against the active catalog generation.
pub fn local_rule_row(
    data: &LocalRuleRowData,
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
    let tooltip: SharedString = format!("{}\nОткрыть правило и историю версий", data.title).into();
    let active_revision = data
        .active_revision
        .map_or_else(|| "Неактивно".to_owned(), |revision| revision.to_string());
    let active_effect = match (data.active_revision, data.active_effect) {
        (Some(_), Some(effect)) => effect.label(),
        (Some(_), None) => "Не указан",
        (None, _) => "Не применяется",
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
                    .id("local-rule-title")
                    .truncate()
                    .child(data.title.clone())
                    .tooltip(tooltip_builder(tooltip, palette)),
            )
            .child(value_cell(
                "latest-effect",
                1,
                data.effect.label().into(),
                C::Text,
                false,
                palette,
            ))
            .child(value_cell(
                "latest-revision",
                2,
                data.latest_revision.to_string().into(),
                C::Text,
                true,
                palette,
            ))
            .child(value_cell(
                "active-revision",
                3,
                active_revision.into(),
                if data.active_revision.is_some() {
                    C::Info
                } else {
                    C::TextSecondary
                },
                false,
                palette,
            ))
            .child(value_cell(
                "active-effect",
                4,
                active_effect.into(),
                C::Text,
                false,
                palette,
            )),
    )
}
