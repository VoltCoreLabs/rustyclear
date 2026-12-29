//! Explicit, session-only scope selection. This UI cannot enumerate registry
//! hives or authorize a scan; the owner supplies actual bounded SID choices.

use std::{ops::Range, rc::Rc};

use gpui::{
    App, Div, ElementId, FocusHandle, KeyBinding, SharedString, Stateful, UniformListScrollHandle,
    Window, actions, div, prelude::*, px, uniform_list,
};

use super::programs::tooltip_builder;
use crate::{
    assets::{IconName, IconSize, icon},
    theme::{ColorRole as C, Palette, Radius, Spacing, TextStyle, geometry},
};

/// Matches the native loaded-profile choice cap. No hidden overflow rows.
pub const LOADED_SCOPE_CHOICE_LIMIT: usize = 128;
const CHOICE_KEY_CONTEXT: &str = "RustyClearLoadedScopeChoice";

actions!(rustyclear_loaded_scope, [ChooseLoadedProfile]);

pub fn bind_loaded_scope_keys(cx: &mut App) {
    cx.bind_keys([
        KeyBinding::new("enter", ChooseLoadedProfile, Some(CHOICE_KEY_CONTEXT)),
        KeyBinding::new("space", ChooseLoadedProfile, Some(CHOICE_KEY_CONTEXT)),
    ]);
}

/// The label is the actual supported SID, never a guessed username. The owning
/// screen associates the transient row index with a typed choice/generation.
#[derive(Clone)]
pub struct LoadedProfileRow {
    pub sid: SharedString,
    pub selected: bool,
    pub focus: FocusHandle,
}

#[derive(Clone, Copy)]
pub enum LoadedScopeState<'a> {
    Idle,
    Listing,
    Ready {
        rows: &'a [LoadedProfileRow],
        partial: bool,
    },
    Error {
        detail: &'a str,
    },
}

/// Inform the user which scope is selected, without implying that a scan was
/// started or finished. The owner exposes the separate deliberate scan action.
pub fn loaded_scope_banner(selected: Option<&str>, palette: Palette) -> Div {
    match selected {
        Some(sid) => notice(
            "Выбран другой загруженный профиль",
            format!(
                "SID: {sid}. Только чтение, сведения сеанса остаются в памяти RustyClear. При возврате к своей области, отмене, повторном запросе или закрытии список сразу убирается из интерфейса. Незавершённое чтение отменяется кооперативно, а его результат отбрасывается. Предварительная проверка, открытие и копирование путей, иконки приложений и удаление здесь недоступны."
            ),
            Tone::Warning,
            palette,
        ),
        None => notice(
            "Текущий пользователь и компьютер",
            "Это исходная область каталога. Другие профили не читаются автоматически.",
            Tone::Info,
            palette,
        ),
    }
}

/// Display actual consent/listing state. Selecting a row only chooses the SID;
/// it cannot start reading applications. The owner must use a separate action.
pub fn loaded_scope_panel(
    state: LoadedScopeState<'_>,
    palette: Palette,
    on_choose: impl Fn(usize, &mut Window, &mut App) + 'static,
) -> Div {
    let panel = div()
        .flex()
        .flex_col()
        .gap(Spacing::S12.px())
        .p(Spacing::S16.px())
        .border_1()
        .border_color(palette.color(C::Border))
        .rounded(Radius::Panel.px())
        .bg(palette.color(C::Surface))
        .child(TextStyle::SectionTitle.apply(div().child("Загруженные профили")))
        .child(notice(
            "Явный выбор области",
            "Сначала можно запросить только SID уже загруженных пользовательских профилей. Для чтения программ потребуется отдельное действие после выбора конкретного SID.",
            Tone::Info,
            palette,
        ));

    match state {
        LoadedScopeState::Idle => panel.child(notice(
            "Список SID не запрашивался",
            "Программы других профилей не читались.",
            Tone::Neutral,
            palette,
        )),
        LoadedScopeState::Listing => panel.child(notice(
            "Получаем список SID",
            "Читаются только идентификаторы уже загруженных профилей. Программы ещё не читаются.",
            Tone::Neutral,
            palette,
        )),
        LoadedScopeState::Error { detail } => panel.child(notice(
            "Не удалось получить список профилей",
            detail.to_owned(),
            Tone::Danger,
            palette,
        )),
        LoadedScopeState::Ready { rows, partial } => {
            if rows.is_empty() {
                return panel.child(notice(
                    if partial {
                        "Доступные SID не получены"
                    } else {
                        "Другие загруженные профили не найдены"
                    },
                    if partial {
                        "Получены неполные сведения. Это не означает, что других профилей нет."
                    } else {
                        "В полученном списке нет других доступных пользовательских профилей."
                    },
                    if partial {
                        Tone::Warning
                    } else {
                        Tone::Neutral
                    },
                    palette,
                ));
            }

            let shown = rows.len().min(LOADED_SCOPE_CHOICE_LIMIT);
            let handler = Rc::new(on_choose);
            let panel = panel
                .when(partial, |panel| {
                    panel.child(notice(
                        "Список получен не полностью",
                        "Можно выбрать только один из показанных доступных SID. Остальные профили не предполагаются известными.",
                        Tone::Warning,
                        palette,
                    ))
                })
                .when(rows.len() > shown, |panel| {
                    panel.child(notice(
                        "Отображена только часть списка",
                        format!("Показано {shown} из {} полученных идентификаторов.", rows.len()),
                        Tone::Warning,
                        palette,
                    ))
                })
                .child(TextStyle::Caption.apply(
                    div()
                        .text_color(palette.color(C::TextSecondary))
                        .child(format!("Доступно для выбора: {shown}")),
                ));

            panel.child(
                div().flex().flex_col().gap(Spacing::S4.px()).children(
                    rows.iter()
                        .take(shown)
                        .enumerate()
                        .map(|(index, row)| profile_row(index, row, palette, handler.clone())),
                ),
            )
        }
    }
}

fn profile_row(
    index: usize,
    row: &LoadedProfileRow,
    palette: Palette,
    handler: Rc<impl Fn(usize, &mut Window, &mut App) + 'static>,
) -> Stateful<Div> {
    let keyboard = handler.clone();
    let clear = palette.color(C::Window).opacity(0.);
    let focus = palette.color(C::Focus);
    let fill = palette.color(if row.selected {
        C::AccentSoft
    } else {
        C::Surface
    });
    let text = palette.color(if row.selected { C::AccentText } else { C::Text });
    let hover = palette.color(if row.selected {
        C::AccentSoft
    } else {
        C::SurfaceHover
    });
    TextStyle::Table.apply(
        div()
            .id(("loaded-profile-choice", index))
            .min_h(px(geometry::TABLE_ROW_HEIGHT))
            .flex()
            .items_center()
            .gap(Spacing::S12.px())
            .px(Spacing::S12.px())
            .py(Spacing::S8.px())
            .rounded(Radius::Control.px())
            .border_2()
            .border_color(clear)
            .bg(fill)
            .text_color(text)
            .track_focus(&row.focus)
            .tab_stop(true)
            .key_context(CHOICE_KEY_CONTEXT)
            .cursor_pointer()
            .focus(move |style| style.border_color(focus))
            .hover(move |style| style.bg(hover))
            .on_click(move |_, window, cx| {
                cx.stop_propagation();
                handler(index, window, cx);
            })
            .on_action(move |_: &ChooseLoadedProfile, window, cx| {
                cx.stop_propagation();
                keyboard(index, window, cx);
            })
            .child(
                div()
                    .min_w_0()
                    .flex_1()
                    .whitespace_normal()
                    .child(row.sid.clone()),
            )
            .child(
                TextStyle::Caption.apply(div().flex_none().text_color(text).child(
                    if row.selected {
                        "Выбран SID"
                    } else {
                        "Выбрать"
                    },
                )),
            ),
    )
}

/// Metadata only. Separate from the normal program rows so no foreign
/// registration can acquire their action, checkbox, icon or context-menu API.
#[derive(Clone)]
pub struct LoadedRegistrationRow {
    pub key: ElementId,
    pub name: SharedString,
    pub publisher: SharedString,
    pub version: SharedString,
    pub kind: SharedString,
    pub estimated_size: SharedString,
    pub protection: SharedString,
}

/// Bounded viewport and true visible-range virtualization. The owner supplies
/// authoritative count, loading/error/partial state, and an isolated result set.
pub fn loaded_registrations_table(
    count: usize,
    scroll: UniformListScrollHandle,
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
        .border_color(palette.color(C::Border))
        .rounded(Radius::Panel.px())
        .bg(palette.color(C::Surface))
        .child(
            TextStyle::Table.apply(
                div()
                    .h(px(geometry::TABLE_HEADER_HEIGHT))
                    .flex_shrink_0()
                    .flex()
                    .items_center()
                    .bg(palette.color(C::SurfaceSubtle))
                    .text_color(palette.color(C::TextSecondary))
                    .child(name_column().truncate().child("Программа / издатель"))
                    .children(
                        ["Версия", "Тип", "Размер (оценка)", "Признаки защиты"]
                            .into_iter()
                            .map(|label| value_column().truncate().child(label)),
                    ),
            ),
        )
        .child(
            uniform_list("loaded-registrations", count, processor)
                .flex_1()
                .min_h_0()
                .w_full()
                .track_scroll(scroll),
        )
}

pub fn loaded_registration_row(row: &LoadedRegistrationRow, palette: Palette) -> Stateful<Div> {
    let name_detail: SharedString = format!("{}\n{}", row.name, row.publisher).into();
    TextStyle::Table.apply(
        div()
            .id(row.key.clone())
            .w_full()
            .h(px(geometry::TABLE_ROW_HEIGHT))
            .flex()
            .items_center()
            .border_t_1()
            .border_color(palette.color(C::Border))
            .text_color(palette.color(C::Text))
            .child(
                name_column()
                    .id("registration-name")
                    .flex()
                    .flex_col()
                    .child(div().min_w_0().truncate().child(row.name.clone()))
                    .child(
                        TextStyle::Caption.apply(
                            div()
                                .min_w_0()
                                .truncate()
                                .text_color(palette.color(C::TextSecondary))
                                .child(row.publisher.clone()),
                        ),
                    )
                    .tooltip(tooltip_builder(name_detail, palette)),
            )
            .child(registration_value("version", &row.version, palette, false))
            .child(registration_value("kind", &row.kind, palette, false))
            .child(registration_value(
                "estimate",
                &row.estimated_size,
                palette,
                true,
            ))
            .child(registration_value(
                "protection",
                &row.protection,
                palette,
                false,
            )),
    )
}

fn name_column() -> Div {
    div().w(px(240.)).flex_none().px(Spacing::S8.px())
}

fn value_column() -> Div {
    div().flex_1().min_w_0().px(Spacing::S8.px())
}

fn registration_value(
    id: &'static str,
    value: &SharedString,
    palette: Palette,
    right: bool,
) -> Stateful<Div> {
    value_column()
        .id(id)
        .when(right, |cell| cell.text_right())
        .truncate()
        .child(value.clone())
        .tooltip(tooltip_builder(value.clone(), palette))
}

#[derive(Clone, Copy)]
enum Tone {
    Neutral,
    Info,
    Warning,
    Danger,
}

fn notice(
    title: impl Into<SharedString>,
    detail: impl Into<SharedString>,
    tone: Tone,
    palette: Palette,
) -> Div {
    let (symbol, foreground, background) = match tone {
        Tone::Neutral => (IconName::Info, C::TextSecondary, C::SurfaceSubtle),
        Tone::Info => (IconName::Info, C::Info, C::InfoSoft),
        Tone::Warning => (IconName::Warning, C::Warning, C::WarningSoft),
        Tone::Danger => (IconName::Warning, C::Danger, C::DangerSoft),
    };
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
                .child(TextStyle::BodyEmphasis.apply(div().whitespace_normal().child(title.into())))
                .child(TextStyle::Body.apply(div().whitespace_normal().child(detail.into()))),
        )
}
