//! Ordinary local machine read-only service manager. Explicit query only.
mod projection;
use super::page_title;
use crate::{
    app::{CloseDetails, Command, Desktop, ListNext, ListOpen, ListPrevious},
    services::{ServiceFilter, ServicePage},
    views::control,
};
use gpui::{Context, Div, FocusHandle, SharedString, Stateful, Window, div, prelude::*, px};
use rustyclear_ui::{
    components::{ButtonState, ButtonVariant, button, services as u},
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
pub(crate) fn services(desktop: &Desktop, palette: Palette, cx: &Context<Desktop>) -> Div {
    let state = &desktop.services;
    let generation = state.generation();
    let ready = !state.busy();
    let ui = (palette, cx);
    let mut screen=div().key_context("RustyClearServices").flex().flex_col().flex_1().min_h_0().min_w_0().gap(Spacing::S8.px())
        .on_action(cx.listener(|this,_:&CloseDetails,window:&mut Window,cx|{let generation=this.services.generation();let command=if this.services.busy(){Command::ServiceCancel(generation)}else{Command::ServiceBack(generation)};this.dispatch(command,window,cx);cx.stop_propagation();}))
        .child(page_title("Службы","Локальный каталог служб Windows. Только чтение, без запуска, остановки, отключения или удаления.",palette))
        .when_some(state.notice,|this,notice|this.child(TextStyle::Body.apply(div().whitespace_normal().text_color(palette.color(ColorRole::Warning)).child(notice))))
        .when_some(state.pending_label(),|this,label|this.child(TextStyle::Caption.apply(div().whitespace_normal().child(label))));
    let mut actions = div().flex().flex_wrap().gap(Spacing::S4.px());
    if state.busy() && !state.cancel_requested() {
        actions = actions.child(action(
            "service-cancel",
            "Отменить запрос",
            ButtonVariant::Secondary,
            true,
            &desktop.services_cancel_focus,
            Command::ServiceCancel(generation),
            ui,
        ));
    }
    match state.page {
        ServicePage::CatalogueConsent => {
            actions = actions
                .child(action(
                    "service-back",
                    "Назад",
                    ButtonVariant::Secondary,
                    ready,
                    &desktop.services_back_focus,
                    Command::ServiceBack(generation),
                    ui,
                ))
                .child(action(
                    "service-start",
                    "Прочитать список служб",
                    ButtonVariant::Primary,
                    ready && desktop.native_scan_available(),
                    &desktop.services_start_focus,
                    Command::ServiceStart(generation),
                    ui,
                ));
            return screen.child(actions).child(
                div()
                    .id("service-catalogue-consent-scroll")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .child(u::service_catalogue_consent_panel(palette)),
            );
        }
        ServicePage::Detail(index) | ServicePage::ConfigConsent(index) => {
            let Some(row) = state.row(index) else {
                return screen.child(
                    TextStyle::Body.apply(div().child("Выбранная строка больше не подтверждена.")),
                );
            };
            let row = projection::row(row, index);
            let finished_at = state
                .report
                .as_ref()
                .and_then(|report| projection::coverage(report).finished_at);
            actions = actions.child(action(
                "service-back",
                "Назад",
                ButtonVariant::Secondary,
                ready,
                &desktop.services_back_focus,
                Command::ServiceBack(generation),
                ui,
            ));
            let mut body = div()
                .flex()
                .flex_col()
                .gap(Spacing::S8.px())
                .child(u::service_selected_panel(&row, finished_at, palette));
            if !state.session_current() {
                body=body.child(TextStyle::Body.apply(div().whitespace_normal().text_color(palette.color(ColorRole::Warning)).child("Доступно только прежнее наблюдение. Для нового запроса конфигурации нужен новый явно запрошенный список.")));
            }
            if state.page == ServicePage::ConfigConsent(index) {
                actions = actions.child(action(
                    "service-config-start",
                    "Прочитать конфигурацию",
                    ButtonVariant::Primary,
                    ready && state.session_current() && desktop.native_scan_available(),
                    &desktop.services_start_focus,
                    Command::ServiceConfigStart(generation, index),
                    ui,
                ));
                body = body.child(u::service_config_consent_panel(&row, palette));
            } else {
                if state.session_current() && ready && desktop.native_scan_available() {
                    actions = actions.child(action(
                        "service-config-consent",
                        "Проверить конфигурацию…",
                        ButtonVariant::Secondary,
                        true,
                        &desktop.services_config_focus,
                        Command::ServiceConfigConsent(generation, index),
                        ui,
                    ));
                }
                if let Some(report) = &state.configuration {
                    body = body.child(u::service_config_report_panel(
                        &projection::config(report),
                        palette,
                    ));
                }
            }
            return screen.child(actions).child(
                div()
                    .id("service-detail-scroll")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .child(body),
            );
        }
        ServicePage::List => {}
    }
    actions = actions.child(action(
        "service-consent",
        if state.report.is_some() {
            "Обновить список…"
        } else {
            "Получить список…"
        },
        ButtonVariant::Primary,
        ready && desktop.native_scan_available(),
        &desktop.services_consent_focus,
        Command::ServiceConsent(generation),
        ui,
    ));
    screen = screen.child(actions);
    let Some(report) = state.report.as_ref() else {
        return screen.child(TextStyle::Body.apply(div().whitespace_normal().child("Список ещё не получен. Переход на страницу не вызывает чтение SCM. Результаты хранятся только в памяти до выхода из раздела.")));
    };
    screen = screen.child(
        div()
            .id("service-coverage-scroll")
            .max_h(px(150.))
            .overflow_y_scroll()
            .child(u::service_catalogue_coverage_panel(
                &projection::coverage(report),
                palette,
            )),
    );
    if !report.status.usable() {
        return screen;
    }
    screen=screen.when(!state.session_current(),|this|this.child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(ColorRole::Warning)).child("Прежнее наблюдение: окно выбора для запроса конфигурации истекло или утратило актуальность. Состояние служб не отслеживается в реальном времени."))))
        .child(desktop.services_search.clone()).child(div().flex().flex_wrap().gap(Spacing::S4.px()).children(ServiceFilter::ALL.into_iter().enumerate().map(|(index,filter)|action(["svc-all","svc-running","svc-stopped","svc-paused","svc-transition","svc-own","svc-shared"][index],filter.label(),if state.filter==filter{ButtonVariant::Primary}else{ButtonVariant::Secondary},ready,&desktop.services_filter_focus[index],Command::ServiceFilter(generation,filter),ui))))
        .child(TextStyle::Caption.apply(div().child(format!("Показано по фильтру: {} из {} строк последнего наблюдения",state.visible.len(),report.rows.len()))));
    let table = u::service_table(
        state.visible.len(),
        state.scroll.clone(),
        state.horizontal.clone(),
        cx.processor(move |this, range: std::ops::Range<usize>, window, cx| {
            let state = &this.services;
            if state.generation() != generation {
                return Vec::new();
            }
            range
                .filter_map(|index| {
                    let actual = *state.visible.get(index)?;
                    let row = state.row(actual)?;
                    let key = row.key.clone();
                    let selected = state.focused == Some(actual);
                    let view = cx.weak_entity();
                    Some(u::service_row(
                        &projection::row(row, actual),
                        index,
                        selected && this.services_list_focus.is_focused(window),
                        selected,
                        palette,
                        !state.busy(),
                        move |clicked, window, cx| {
                            if clicked == index
                                && let Some(view) = view.upgrade()
                            {
                                view.update(cx, |this, cx| {
                                    this.service_inspect(generation, actual, &key, window, cx)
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
            .id("services-list-focus")
            .flex_1()
            .min_h_0()
            .min_w_0()
            .flex()
            .flex_col()
            .border_1()
            .border_color(palette.color(ColorRole::Border))
            .focus(move |style| style.border_color(palette.color(ColorRole::Focus)))
            .track_focus(&desktop.services_list_focus)
            .tab_stop(ready)
            .key_context("RustyClearServicesList")
            .on_action(cx.listener(|this, _: &ListNext, _, cx| {
                this.service_step(true, cx);
                cx.stop_propagation();
            }))
            .on_action(cx.listener(|this, _: &ListPrevious, _, cx| {
                this.service_step(false, cx);
                cx.stop_propagation();
            }))
            .on_action(cx.listener(|this, _: &ListOpen, window, cx| {
                this.service_open_focused(window, cx);
                cx.stop_propagation();
            }))
            .child(table),
    )
}
