//! Read-only history presentation. The owning screen supplies actual store results.

use gpui::{Div, FontWeight, ParentElement, SharedString, Styled, div, px};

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

/// A display-only panel. Loading or error may retain the last successful page.
/// The owning screen controls refresh, scrolling and navigation.
pub fn history_panel(rows: &[HistoryRowData], state: HistoryState<'_>, palette: Palette) -> Div {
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
            if rows.is_empty() {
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
            if rows.is_empty() {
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
        HistoryState::Ready if rows.is_empty() => panel.child(notice(
            "Записей пока нет",
            "Журнал не содержит сохранённых операций.",
            HistoryTone::Neutral,
            palette,
        )),
        HistoryState::Ready => panel,
    };

    if rows.is_empty() {
        return panel;
    }

    let shown = rows.len().min(HISTORY_PAGE_LIMIT);
    panel = panel.child(
        TextStyle::Caption.apply(
            div()
                .text_color(palette.color(ColorRole::TextSecondary))
                .child(format!("Записей в выборке: {shown}")),
        ),
    );
    if rows.len() > shown {
        panel = panel.child(notice(
            "Показана только часть выборки",
            format!("Отображено {shown} из {} переданных записей.", rows.len()),
            HistoryTone::Info,
            palette,
        ));
    }

    panel.child(
        div()
            .flex()
            .flex_col()
            .child(table_header(palette))
            .children(rows.iter().take(shown).map(|row| table_row(row, palette))),
    )
}

fn tone_roles(tone: HistoryTone) -> (IconName, ColorRole, ColorRole) {
    use ColorRole as C;
    match tone {
        HistoryTone::Neutral => (IconName::History, C::TextSecondary, C::SurfaceSubtle),
        HistoryTone::Info => (IconName::Info, C::Info, C::InfoSoft),
        HistoryTone::Success => (IconName::History, C::Success, C::SuccessSoft),
        HistoryTone::Warning => (IconName::Warning, C::Warning, C::WarningSoft),
        HistoryTone::Danger => (IconName::Warning, C::Danger, C::DangerSoft),
    }
}

fn notice(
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

fn table_row(row: &HistoryRowData, palette: Palette) -> Div {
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

    TextStyle::Table.apply(
        table_line(geometry::TABLE_ROW_HEIGHT)
            .border_t_1()
            .border_color(palette.color(ColorRole::Border))
            .child(cell().child(row.when.clone()))
            .child(cell().child(row.application.clone()))
            .child(cell().child(row.operation.clone()))
            .child(cell().child(status_badge(row, palette)))
            .child(result),
    )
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
