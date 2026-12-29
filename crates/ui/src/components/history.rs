//! Read-only history presentation. The owning screen supplies actual store results.

use gpui::{
    App, Div, ElementId, FocusHandle, FontWeight, InteractiveElement, KeyBinding, ParentElement,
    ScrollHandle, SharedString, Stateful, StatefulInteractiveElement, Styled, Window, actions, div,
    px,
};
use std::rc::Rc;

use crate::{
    assets::{IconName, IconSize, icon},
    theme::{ColorRole, Palette, Radius, Spacing, TextStyle, geometry},
};

/// The view renders at most one bounded page of real records.
pub const HISTORY_PAGE_LIMIT: usize = 50;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HistoryTone {
    Neutral,
    Info,
    Success,
    Warning,
    Danger,
}

/// Display-only projection of an actual operation summary.
/// Identifiers, time and status labels are supplied by the owning screen,
/// rather than invented here. Never pass raw paths, command lines or secrets.
#[derive(Clone, Debug)]
pub struct HistoryRowData {
    pub when: SharedString,
    pub application: SharedString,
    pub operation: SharedString,
    pub status: SharedString,
    pub result: SharedString,
    pub tone: HistoryTone,
    pub requires_reconciliation: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HistoryState<'a> {
    Loading,
    Ready,
    /// An owner-sanitized explanation, safe to show in the UI.
    Error(&'a str),
}

const HISTORY_KEY_CONTEXT: &str = "RustyClearHistoryDetail";
actions!(rustyclear_history, [OpenHistoryDetails]);

pub fn bind_history_keys(cx: &mut App) {
    super::history_detail::bind_history_copy_keys(cx);
    cx.bind_keys([
        KeyBinding::new("enter", OpenHistoryDetails, Some(HISTORY_KEY_CONTEXT)),
        KeyBinding::new("space", OpenHistoryDetails, Some(HISTORY_KEY_CONTEXT)),
    ]);
}

/// The owner associates the current page/generation with a typed operation ID.
/// This key and index identify only a visible presentation row.
#[derive(Clone)]
pub struct HistorySelectionRow {
    pub data: HistoryRowData,
    pub key: ElementId,
    pub focus: FocusHandle,
}

/// A display-only panel, usable for the overview or a stale snapshot.
pub fn history_panel(rows: &[HistoryRowData], state: HistoryState<'_>, palette: Palette) -> Div {
    let panel = history_shell(rows.len(), state, palette);
    if rows.is_empty() {
        return panel;
    }
    panel.child(
        div()
            .flex()
            .flex_col()
            .child(table_header(palette))
            .children(
                rows.iter()
                    .take(HISTORY_PAGE_LIMIT)
                    .map(|row| table_row(row, palette)),
            ),
    )
}

/// Actual open-details controls only while the current history page is ready.
/// Stale loading/error rows retain their passive display, not old actions.
pub fn history_panel_selectable(
    rows: &[HistorySelectionRow],
    state: HistoryState<'_>,
    palette: Palette,
    scroll: &ScrollHandle,
    on_open: impl Fn(usize, &mut Window, &mut App) + 'static,
) -> Div {
    // The owner supplies a bounded height. Keep the header fixed and make each
    // operation row a direct child of the tracked viewport for exact focus scroll.
    let panel = history_shell(rows.len(), state, palette).flex_1().min_h_0();
    if rows.is_empty() {
        return panel;
    }
    let body = div()
        .id("history-rows-scroll")
        .flex_1()
        .min_h_0()
        .overflow_y_scroll()
        .track_scroll(scroll);
    let body = if state == HistoryState::Ready {
        let handler = Rc::new(on_open);
        body.children(
            rows.iter()
                .take(HISTORY_PAGE_LIMIT)
                .enumerate()
                .map(|(index, row)| selectable_row(index, row, palette, handler.clone())),
        )
    } else {
        // Previous rows remain readable, but stale rows have no open action.
        body.children(
            rows.iter()
                .take(HISTORY_PAGE_LIMIT)
                .map(|row| table_row(&row.data, palette)),
        )
    };
    panel.child(
        div()
            .flex_1()
            .min_h_0()
            .flex()
            .flex_col()
            .child(table_header(palette).flex_shrink_0())
            .child(body),
    )
}

fn history_shell(count: usize, state: HistoryState<'_>, palette: Palette) -> Div {
    let mut panel = div()
        .flex()
        .flex_col()
        .gap(Spacing::S12.px())
        .p(Spacing::S16.px())
        .rounded(Radius::Panel.px())
        .border_1()
        .border_color(palette.color(ColorRole::Border))
        .bg(palette.color(ColorRole::Surface))
        .child(TextStyle::SectionTitle.apply(div().child("Журнал операций")));

    panel = match state {
        HistoryState::Loading => panel.child(notice(
            "Читаем журнал",
            if count == 0 {
                "Получаем сохранённые записи."
            } else {
                "Пока показаны данные последней успешной загрузки."
            },
            HistoryTone::Info,
            palette,
        )),
        HistoryState::Error(detail) => {
            let panel = panel.child(notice(
                "Не удалось прочитать журнал",
                detail.to_owned(),
                HistoryTone::Danger,
                palette,
            ));
            if count == 0 {
                panel
            } else {
                panel.child(notice(
                    "Данные не обновлены",
                    "Показаны записи последней успешной загрузки.",
                    HistoryTone::Warning,
                    palette,
                ))
            }
        }
        HistoryState::Ready if count == 0 => panel.child(notice(
            "Записей пока нет",
            "Журнал не содержит сохранённых операций.",
            HistoryTone::Neutral,
            palette,
        )),
        HistoryState::Ready => panel,
    };

    if count == 0 {
        return panel;
    }

    let shown = count.min(HISTORY_PAGE_LIMIT);
    panel = panel.child(
        TextStyle::Caption.apply(
            div()
                .text_color(palette.color(ColorRole::TextSecondary))
                .child(format!("Записей в выборке: {shown}")),
        ),
    );
    if count > shown {
        panel = panel.child(notice(
            "Показана только часть выборки",
            format!("Отображено {shown} из {} переданных записей.", count),
            HistoryTone::Info,
            palette,
        ));
    }

    panel
}

pub(super) fn tone_roles(tone: HistoryTone) -> (IconName, ColorRole, ColorRole) {
    use ColorRole as C;
    match tone {
        HistoryTone::Neutral => (IconName::History, C::TextSecondary, C::SurfaceSubtle),
        HistoryTone::Info => (IconName::Info, C::Info, C::InfoSoft),
        HistoryTone::Success => (IconName::History, C::Success, C::SuccessSoft),
        HistoryTone::Warning => (IconName::Warning, C::Warning, C::WarningSoft),
        HistoryTone::Danger => (IconName::Warning, C::Danger, C::DangerSoft),
    }
}

pub(super) fn notice(
    title: &'static str,
    detail: impl Into<SharedString>,
    tone: HistoryTone,
    palette: Palette,
) -> Div {
    let (symbol, foreground, background) = tone_roles(tone);
    div()
        .flex()
        .items_start()
        .gap(Spacing::S12.px())
        .p(Spacing::S12.px())
        .rounded(Radius::Panel.px())
        .bg(palette.color(background))
        .child(icon(symbol, IconSize::Toolbar, palette.color(foreground)))
        .child(
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .flex_col()
                .gap(Spacing::S4.px())
                .child(TextStyle::BodyEmphasis.apply(div().child(title)))
                .child(TextStyle::Body.apply(div().whitespace_normal().child(detail.into()))),
        )
}

fn cell() -> Div {
    div().flex_1().min_w_0().whitespace_normal()
}

fn table_line(height: f32) -> Div {
    div()
        .min_h(px(height))
        .flex()
        .items_start()
        .gap(Spacing::S12.px())
        .px(Spacing::S12.px())
        .py(Spacing::S8.px())
}

fn table_header(palette: Palette) -> Div {
    TextStyle::Table
        .apply(
            table_line(geometry::TABLE_HEADER_HEIGHT)
                .rounded(Radius::Small.px())
                .bg(palette.color(ColorRole::SurfaceSubtle))
                .text_color(palette.color(ColorRole::TextSecondary))
                .children(
                    ["Время", "Приложение", "Операция", "Статус", "Результат"]
                        .into_iter()
                        .map(|label| cell().child(label)),
                ),
        )
        .font_weight(FontWeight::MEDIUM)
}

fn row_content(row: &HistoryRowData, palette: Palette, details: bool) -> Div {
    let mut result = cell()
        .flex()
        .flex_col()
        .gap(Spacing::S4.px())
        .child(div().whitespace_normal().child(row.result.clone()));
    if row.requires_reconciliation {
        let color = palette.color(ColorRole::Warning);
        result = result.child(
            TextStyle::Caption.apply(
                div()
                    .flex()
                    .items_start()
                    .gap(Spacing::S4.px())
                    .text_color(color)
                    .child(icon(IconName::Warning, IconSize::Inline, color))
                    .child(cell().child("Требуется сверка состояния")),
            ),
        );
    }

    if details {
        result = result.child(
            TextStyle::Caption.apply(
                div()
                    .flex()
                    .items_start()
                    .gap(Spacing::S4.px())
                    .text_color(palette.color(ColorRole::AccentText))
                    .child(icon(
                        IconName::Info,
                        IconSize::Inline,
                        palette.color(ColorRole::AccentText),
                    ))
                    .child(cell().child("Сведения")),
            ),
        );
    }
    TextStyle::Table.apply(
        table_line(geometry::TABLE_ROW_HEIGHT)
            .child(cell().child(row.when.clone()))
            .child(cell().child(row.application.clone()))
            .child(cell().child(row.operation.clone()))
            .child(cell().child(status_badge(row, palette)))
            .child(result),
    )
}

fn table_row(row: &HistoryRowData, palette: Palette) -> Div {
    row_content(row, palette, false)
        .border_t_1()
        .border_color(palette.color(ColorRole::Border))
}

fn selectable_row(
    index: usize,
    row: &HistorySelectionRow,
    palette: Palette,
    handler: Rc<impl Fn(usize, &mut Window, &mut App) + 'static>,
) -> Stateful<Div> {
    let keyboard = handler.clone();
    let click_focus = row.focus.clone();
    let key_focus = row.focus.clone();
    let clear = palette.color(ColorRole::Window).opacity(0.);
    let focus = palette.color(ColorRole::Focus);
    let hover = palette.color(ColorRole::SurfaceHover);
    let pressed = palette.color(ColorRole::SurfacePressed);
    row_content(&row.data, palette, true)
        .id(row.key.clone())
        // Reserve ring space without shifting the aligned column padding.
        .px(Spacing::S12.px() - px(geometry::FOCUS_RING))
        .py(Spacing::S8.px() - px(geometry::FOCUS_RING))
        .rounded(Radius::Control.px())
        .border_2()
        .border_color(clear)
        .track_focus(&row.focus)
        .tab_stop(true)
        .key_context(HISTORY_KEY_CONTEXT)
        .cursor_pointer()
        .hover(move |style| style.bg(hover))
        .active(move |style| style.bg(pressed))
        .focus(move |style| style.border_color(focus))
        .on_click(move |_, window, cx| {
            cx.stop_propagation();
            window.focus(&click_focus);
            handler(index, window, cx);
        })
        .on_action(move |_: &OpenHistoryDetails, window, cx| {
            if key_focus.is_focused(window) {
                cx.stop_propagation();
                keyboard(index, window, cx);
            }
        })
}

fn status_badge(row: &HistoryRowData, palette: Palette) -> Div {
    let (symbol, foreground, background) = tone_roles(row.tone);
    let color = palette.color(foreground);
    div()
        .flex()
        .items_start()
        .gap(Spacing::S4.px())
        .px(Spacing::S8.px())
        .py(Spacing::S4.px())
        .rounded(Radius::Small.px())
        .bg(palette.color(background))
        .text_color(color)
        .child(icon(symbol, IconSize::Small, color))
        .child(cell().child(row.status.clone()))
}
