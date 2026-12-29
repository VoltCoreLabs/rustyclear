use gpui::{Div, Window, div, prelude::*};
use rustyclear_ui::{
    assets::IconName,
    components::{ButtonState, ButtonVariant, button},
    theme::{ColorRole, Palette, Spacing, TextStyle},
};

use crate::{
    app::{Command, Desktop, Page},
    inventory::ScanPhase,
    views::control,
};

use super::{banner, fact, page_layout, page_title, panel, storage_panel};
pub(crate) fn overview(
    desktop: &Desktop,
    window: &Window,
    palette: Palette,
    cx: &Context<Desktop>,
) -> Div {
    let refresh = button(
        "refresh-host",
        "Обновить",
        ButtonVariant::Primary,
        if desktop.probing {
            ButtonState::Loading
        } else {
            ButtonState::Enabled
        },
        palette,
    );
    // Retain the focused control while a refresh is running. The command coalesces
    // repeated activation, and the Loading variant does not advertise an active target.
    let refresh = if desktop.probing {
        refresh.track_focus(&desktop.refresh_focus).tab_stop(true)
    } else {
        control(refresh, &desktop.refresh_focus, Command::Refresh, cx)
    };
    page_layout()
        .child(
            div()
                .flex()
                .items_start()
                .justify_between()
                .gap(Spacing::S16.px())
                .child(page_title(
                    "Обзор",
                    "Диагностика процесса RustyClear и локального журнала.",
                    palette,
                ))
                .child(refresh.flex_shrink_0()),
        )
        .child(
            panel(palette)
                .child(TextStyle::SectionTitle.apply(div().child("Среда выполнения")))
                .when(desktop.probing, |this| {
                    this.child(
                        TextStyle::Body.apply(
                            div()
                                .text_color(palette.color(ColorRole::TextSecondary))
                                .child(if desktop.found_host.is_some() {
                                    "Обновляем диагностику. Ниже последний доступный результат."
                                } else {
                                    "Проверяем архитектуру и права текущего процесса."
                                }),
                        ),
                    )
                })
                .when(desktop.probe_error.is_some() && desktop.found_host.is_some(), |this| {
                    this.child(TextStyle::Body.apply(
                        div()
                            .text_color(palette.color(ColorRole::Warning))
                            .child("Показан предыдущий результат. Обновить данные не удалось."),
                    ))
                })
                .when_some(desktop.found_host, |this, host| {
                    this.child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(Spacing::S8.px())
                            .child(fact("Архитектура Windows", host.native_arch.label(), palette))
                            .child(fact("Архитектура процесса", host.process_arch.label(), palette))
                            .child(fact(
                                "Права процесса",
                                if host.elevated {
                                    "Повышенные"
                                } else {
                                    "Обычные"
                                },
                                palette,
                            )),
                    )
                })
                .when_some(desktop.probe_error.as_deref(), |this, error| {
                    this.child(banner(
                        "Не удалось обновить сведения о процессе",
                        error.to_owned(),
                        IconName::Warning,
                        ColorRole::Warning,
                        ColorRole::WarningSoft,
                        palette,
                    ))
                })
                .child(fact(
                    "Шрифт интерфейса",
                    if desktop.has_local_font {
                        "Golos Text (локальная регистрация)"
                    } else {
                        "Segoe UI (резервный шрифт)"
                    },
                    palette,
                ))
                .child(fact(
                    "Масштаб окна",
                    dpi_label(window.scale_factor()),
                    palette,
                )),
        )
        .child(storage_panel(&desktop.storage, palette))
        .child(
            panel(palette)
                .child(TextStyle::SectionTitle.apply(div().child("Установленные программы")))
                .child(TextStyle::Body.apply(div().child(if desktop.inventory.finished_at.is_some() {
                    format!("{} приложений в {} выборке Win32/MSI.", desktop.inventory.catalog.len(), if desktop.inventory.phase == ScanPhase::Ready { "последней" } else { "предыдущей" })
                } else {
                    "Список ещё не получен. Обновление запускается на странице программ.".to_owned()
                })))
                .child(TextStyle::Caption.apply(div().text_color(palette.color(ColorRole::TextSecondary)).child("Доступно только чтение обнаруженных Win32/MSI-записей. Microsoft Store, остатки и удаления ещё не подключены.")))
                .child(control(button("overview-programs", "Открыть список программ", ButtonVariant::Secondary, ButtonState::Enabled, palette), &desktop.overview_programs_focus, Command::Open(Page::Programs), cx)),
        )
}

fn dpi_label(scale: f32) -> String {
    format!("{:.0}%", scale * 100.)
}
