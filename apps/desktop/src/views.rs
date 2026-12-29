use gpui::{Div, FocusHandle, Stateful, Window, div, prelude::*, px};
use rustyclear_ui::theme::{ColorRole, Palette, Spacing, TextStyle, geometry};

use crate::{
    app::{Activate, Command, Desktop, FocusNext, FocusPrevious, Page, Refresh},
    inventory::ScanPhase,
    navigation, screens,
    storage_worker::{ReadState, ThemeState},
};

pub(super) fn render(desktop: &Desktop, window: &Window, cx: &Context<Desktop>) -> Div {
    let palette = Palette::for_appearance(desktop.theme, window.appearance());
    let compact = window.viewport_size().width < px(geometry::COMPACT_SIDEBAR_THRESHOLD);
    let content = match desktop.page {
        Page::Overview => screens::overview(desktop, window, palette, cx),
        Page::Programs => screens::programs(desktop, window, palette, cx),
        Page::History => screens::history(desktop, palette, cx),
        Page::Settings => screens::settings(desktop, palette, cx),
    };
    TextStyle::Body.apply(
        div()
            .size_full()
            .flex()
            .flex_col()
            .font(desktop.font.clone())
            .bg(palette.color(ColorRole::Window))
            .text_color(palette.color(ColorRole::Text))
            .on_action(cx.listener(|_, _: &FocusNext, window, cx| {
                window.focus_next();
                cx.stop_propagation();
            }))
            .on_action(cx.listener(|_, _: &FocusPrevious, window, cx| {
                window.focus_prev();
                cx.stop_propagation();
            }))
            .on_action(cx.listener(|this, _: &Refresh, window, cx| {
                this.dispatch(Command::Refresh, window, cx);
                cx.stop_propagation();
            }))
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .flex()
                    .child(navigation::render(desktop, palette, compact, cx))
                    .child(
                        div()
                            .id("page-scroll")
                            .flex_1()
                            .min_w_0()
                            .min_h_0()
                            .when(desktop.page != Page::Programs, |this| {
                                this.overflow_y_scroll()
                            })
                            .when(desktop.page == Page::Programs, |this| {
                                this.flex().flex_col().overflow_hidden()
                            })
                            .p(px(geometry::CONTENT_PADDING))
                            .child(content),
                    ),
            )
            .child(status_bar(desktop, palette)),
    )
}

pub(super) fn control(
    element: Stateful<Div>,
    handle: &FocusHandle,
    command: Command,
    cx: &Context<Desktop>,
) -> Stateful<Div> {
    let click_focus = handle.clone();
    let key_focus = handle.clone();
    element
        .key_context("RustyClearControl")
        .track_focus(handle)
        .tab_stop(true)
        .on_click(cx.listener(move |this, _, window, cx| {
            window.focus(&click_focus);
            this.dispatch(command, window, cx);
        }))
        .on_action(cx.listener(move |this, _: &Activate, window, cx| {
            if key_focus.is_focused(window) {
                this.dispatch(command, window, cx);
                cx.stop_propagation();
            }
        }))
}

fn status_bar(desktop: &Desktop, palette: Palette) -> Div {
    let phase = if desktop.closing_since.is_some() {
        "Сохранение перед выходом · повторное закрытие через 5 с — без гарантии"
    } else if desktop.review.loading() {
        "Предварительная проверка · без изменения Windows"
    } else if desktop.inventory.phase == ScanPhase::Running {
        "Обнаружение программ · только чтение"
    } else if desktop.inventory.phase == ScanPhase::Cancelling {
        "Ожидаем завершения отмены обнаружения"
    } else if desktop.inventory.phase == ScanPhase::Error {
        "Каталог не обновлён"
    } else if desktop.inventory.phase == ScanPhase::Cancelled {
        "Обнаружение отменено"
    } else if desktop.inventory.phase == ScanPhase::Ready && !desktop.inventory.persisted {
        "Каталог только в памяти · сохранение не подтверждено"
    } else if desktop.inventory.phase == ScanPhase::Saving {
        "Сохраняем локальный каталог"
    } else if matches!(desktop.storage.theme, ThemeState::Pending) {
        "Сохраняем тему"
    } else if matches!(desktop.storage.theme, ThemeState::Error(_)) {
        "Тема не подтверждена хранилищем"
    } else if matches!(desktop.storage.read, ReadState::Loading) {
        "Читаем локальный журнал"
    } else if matches!(desktop.storage.read, ReadState::Error(_)) {
        "Хранилище недоступно"
    } else if desktop.probing {
        "Проверяем среду выполнения"
    } else if desktop.probe_error.is_some() {
        "Диагностика недоступна"
    } else {
        "Локальное хранилище готово"
    };
    TextStyle::Caption.apply(
        div()
            .h(px(geometry::STATUS_BAR_HEIGHT))
            .flex_shrink_0()
            .px(Spacing::S12.px())
            .flex()
            .items_center()
            .justify_between()
            .gap(Spacing::S12.px())
            .border_t_1()
            .border_color(palette.color(ColorRole::Border))
            .bg(palette.color(ColorRole::SurfaceSubtle))
            .text_color(palette.color(ColorRole::TextSecondary))
            .child("Локальный режим · Без системных изменений")
            .child(phase),
    )
}
