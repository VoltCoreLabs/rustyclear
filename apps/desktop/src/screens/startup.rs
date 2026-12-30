//! Ordinary explicit current-user Run/RunOnce metadata catalogue.
mod projection;
use super::page_title;
use crate::{
    app::{CloseDetails, Command, Desktop, ListNext, ListOpen, ListPrevious},
    startup::{StartupFilter, StartupPage},
    views::control,
};
use gpui::{Context, Div, FocusHandle, SharedString, Stateful, Window, div, prelude::*, px};
use rustyclear_domain::StartupCatalogueStatus;
use rustyclear_ui::{
    components::{ButtonState, ButtonVariant, button, startup as u},
    theme::{ColorRole, Palette, Spacing, TextStyle},
};
fn action(
    id: &'static str,
    label: impl Into<SharedString>,
    variant: ButtonVariant,
    enabled: bool,
    focus: &FocusHandle,
    command: Command,
    ui: (Palette, &Context<Desktop>),
) -> Stateful<Div> {
    let (palette, cx) = ui;
    let element = button(
        id,
        label,
        variant,
        if enabled {
            ButtonState::Enabled
        } else {
            ButtonState::Disabled
        },
        palette,
    );
    if enabled {
        control(element, focus, command, cx)
    } else {
        element
    }
}
pub(crate) fn startup(desktop: &Desktop, palette: Palette, cx: &Context<Desktop>) -> Div {
    let state = &desktop.startup;
    let generation = state.generation();
    let ready = !state.busy();
    let ui = (palette, cx);
    let mut screen=div().key_context("RustyClearStartup").flex().flex_col().flex_1().min_h_0().min_w_0().gap(Spacing::S8.px())
        .on_action(cx.listener(|this,_:&CloseDetails,window:&mut Window,cx|{let generation=this.startup.generation();let command=if this.startup.busy(){Command::StartupCancel(generation)}else{Command::StartupBack(generation)};this.dispatch(command,window,cx);cx.stop_propagation();}))
        .child(page_title("Автозагрузка","Только метаданные двух фиксированных разделов текущего пользователя. Не проверяет запуск или включённость записей.",palette))
        .when_some(state.notice,|this,notice|this.child(TextStyle::Body.apply(div().whitespace_normal().text_color(palette.color(ColorRole::Warning)).child(notice))))
        .when(state.busy(),|this|this.child(TextStyle::Caption.apply(div().whitespace_normal().child(if state.cancel_requested(){"Отмена запрошена; ждём завершения ограниченного вызова реестра."}else{"Читаем ограниченные метаданные. Процент не измеряется."}))));
    let mut actions = div().flex().flex_wrap().gap(Spacing::S4.px());
    if state.busy() && !state.cancel_requested() {
        actions = actions.child(action(
            "startup-cancel",
            "Отменить запрос",
            ButtonVariant::Secondary,
            true,
            &desktop.startup_cancel_focus,
            Command::StartupCancel(generation),
            ui,
        ));
    }
    match state.page {
        StartupPage::Consent => {
            actions = actions
                .child(action(
                    "startup-back",
                    "Назад",
                    ButtonVariant::Secondary,
                    ready,
                    &desktop.startup_back_focus,
                    Command::StartupBack(generation),
                    ui,
                ))
                .child(action(
                    "startup-start",
                    "Прочитать метаданные",
                    ButtonVariant::Primary,
                    ready && desktop.native_scan_available(),
                    &desktop.startup_start_focus,
                    Command::StartupStart(generation),
                    ui,
                ));
            return screen.child(actions).child(
                div()
                    .id("startup-consent-scroll")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .child(u::startup_consent_panel(palette)),
            );
        }
        StartupPage::Detail(index) => {
            let Some(row) = state.row(index) else {
                return screen.child(
                    TextStyle::Body.apply(div().child("Выбранная строка больше не подтверждена.")),
                );
            };
            let row = projection::row(row, index);
            let finished_at = state
                .report
                .as_ref()
                .and_then(|report| projection::report(report).finished_at);
            actions = actions.child(action(
                "startup-back",
                "Назад",
                ButtonVariant::Secondary,
                ready,
                &desktop.startup_back_focus,
                Command::StartupBack(generation),
                ui,
            ));
            return screen.child(actions).child(
                div()
                    .id("startup-detail-scroll")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .child(u::startup_detail_panel(&row, finished_at.as_ref(), palette)),
            );
        }
        StartupPage::List => {}
    }
    actions = actions.child(action(
        "startup-consent",
        if state.report.is_some() {
            "Обновить список…"
        } else {
            "Получить список…"
        },
        ButtonVariant::Primary,
        ready && desktop.native_scan_available(),
        &desktop.startup_consent_focus,
        Command::StartupConsent(generation),
        ui,
    ));
    screen = screen.child(actions);
    let Some(report) = state.report.as_ref() else {
        return screen.child(TextStyle::Body.apply(div().whitespace_normal().child("Список ещё не получен. Переход на страницу не вызывает чтение реестра. Полученные сведения хранятся только в памяти до выхода из раздела.")));
    };
    screen = screen.child(
        div()
            .id("startup-coverage-scroll")
            .max_h(px(180.))
            .overflow_y_scroll()
            .child(u::startup_coverage_panel(
                &projection::report(report),
                palette,
            )),
    );
    if report.status != StartupCatalogueStatus::Observed {
        return screen;
    }
    screen=screen.child(TextStyle::Caption.apply(div().whitespace_normal().child("Сохранено только в памяти: выборка на момент наблюдения, не отслеживание в реальном времени. Поиск только по отображённым именам; скрытые и безымянные записи доступны без текста поиска.")))
        .child(desktop.startup_search.clone()).child(div().flex().flex_wrap().gap(Spacing::S4.px()).children(StartupFilter::ALL.into_iter().enumerate().map(|(index,filter)|action(["startup-all","startup-run","startup-run-once"][index],filter.label(),if state.filter==filter{ButtonVariant::Primary}else{ButtonVariant::Secondary},ready,&desktop.startup_filter_focus[index],Command::StartupFilter(generation,filter),ui))))
        .child(TextStyle::Caption.apply(div().child(format!("Показано по фильтру: {} из {} строк наблюдения",state.visible.len(),report.rows.len()))));
    let table = u::startup_table(
        state.visible.len(),
        state.scroll.clone(),
        state.horizontal.clone(),
        cx.processor(move |this, range: std::ops::Range<usize>, window, cx| {
            let state = &this.startup;
            if state.generation() != generation {
                return Vec::new();
            }
            range
                .filter_map(|index| {
                    let actual = *state.visible.get(index)?;
                    let row = state.row(actual)?;
                    let key = (row.source, row.ordinal);
                    let selected = state.focused == Some(actual);
                    let view = cx.weak_entity();
                    Some(u::startup_row(
                        &projection::row(row, actual),
                        index,
                        selected && this.startup_list_focus.is_focused(window),
                        selected,
                        palette,
                        !state.busy(),
                        move |clicked, window, cx| {
                            if clicked == index
                                && let Some(view) = view.upgrade()
                            {
                                view.update(cx, |this, cx| {
                                    this.startup_inspect(generation, actual, key, window, cx)
                                });
                            }
                        },
                    ))
                })
                .collect()
        }),
        palette,
    );
    screen.child(
        div()
            .id("startup-list-focus")
            .flex_1()
            .min_h_0()
            .min_w_0()
            .flex()
            .flex_col()
            .border_1()
            .border_color(palette.color(ColorRole::Border))
            .focus(move |style| style.border_color(palette.color(ColorRole::Focus)))
            .track_focus(&desktop.startup_list_focus)
            .tab_stop(ready)
            .key_context("RustyClearStartupList")
            .on_action(cx.listener(|this, _: &ListNext, _, cx| {
                this.startup_step(true, cx);
                cx.stop_propagation();
            }))
            .on_action(cx.listener(|this, _: &ListPrevious, _, cx| {
                this.startup_step(false, cx);
                cx.stop_propagation();
            }))
            .on_action(cx.listener(|this, _: &ListOpen, window, cx| {
                this.startup_open_focused(window, cx);
                cx.stop_propagation();
            }))
            .child(table),
    )
}
