use gpui::{Div, FocusHandle, Stateful, Window, div, prelude::*, px};
use rustyclear_ui::theme::{ColorRole, Palette, Spacing, TextStyle, geometry};

use crate::{
    app::{Activate, Command, Desktop, FocusNext, FocusPrevious, Page, Refresh},
    navigation, screens,
};

pub(super) fn render(desktop: &Desktop, window: &Window, cx: &Context<Desktop>) -> Div {
    let palette = Palette::for_appearance(desktop.theme, window.appearance());
    let compact = window.viewport_size().width < px(geometry::COMPACT_SIDEBAR_THRESHOLD);
    let content = match desktop.page {
        Page::Overview => screens::overview(desktop, window, palette, cx),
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
            .on_action(cx.listener(|this, _: &Refresh, _, cx| {
                this.dispatch(Command::Refresh, cx);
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
                            .overflow_y_scroll()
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
        .track_focus(handle)
        .tab_stop(true)
        .on_click(cx.listener(move |this, _, window, cx| {
            window.focus(&click_focus);
            this.dispatch(command, cx);
        }))
        .on_action(cx.listener(move |this, _: &Activate, window, cx| {
            if key_focus.is_focused(window) {
                this.dispatch(command, cx);
                cx.stop_propagation();
            }
        }))
}

fn status_bar(desktop: &Desktop, palette: Palette) -> Div {
    let phase = if desktop.probing {
        "Проверяем среду выполнения"
    } else if desktop.probe_error.is_some() {
        "Диагностика недоступна"
    } else {
        "Диагностика выполнена"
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
            .child("Локальный режим · Только диагностика")
            .child(phase),
    )
}
