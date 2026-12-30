use gpui::{Div, FocusHandle, MouseButton, Stateful, Window, div, point, prelude::*, px};
use rustyclear_ui::{
    components::programs::{ProgramMenuAction, ProgramMenuItem, program_context_menu},
    theme::{ColorRole, Palette, Spacing, TextStyle, geometry},
};

use crate::{
    app::{
        Activate, CloseProgramMenu, Command, Desktop, FocusNext, FocusPrevious, MenuNext,
        MenuPrevious, Page, Refresh,
    },
    inventory::ScanPhase,
    navigation,
    program_menu::MENU_ACTIONS,
    screens,
    storage_worker::{LayoutState, ReadState, ShellState, ThemeState},
};

pub(super) fn render(desktop: &Desktop, window: &Window, cx: &Context<Desktop>) -> Div {
    let palette = Palette::for_appearance(desktop.theme, window.appearance());
    let narrow = window.viewport_size().width < px(geometry::COMPACT_SIDEBAR_THRESHOLD);
    let compact = desktop
        .sidebar_preference
        .compact(window.viewport_size().width);
    let rules_active = desktop.rules.active.is_some();
    let content = if rules_active {
        screens::rules_screen(desktop, window, palette, cx)
    } else {
        match desktop.page {
            Page::Overview => screens::overview(desktop, window, palette, cx),
            Page::Programs if desktop.loaded_scope.active => {
                screens::loaded_scope(desktop, palette, cx)
            }
            Page::Programs => screens::programs(desktop, window, palette, cx),
            Page::Packages => screens::packages(desktop, palette, cx),
            Page::Portable => screens::portable(desktop, palette, cx),
            Page::Disk => screens::disk_analysis(desktop, palette, cx),
            Page::Startup => screens::startup(desktop, palette, cx),
            Page::Services => screens::services(desktop, palette, cx),
            Page::Snapshots => screens::snapshots(desktop, window, palette, cx),
            Page::Quarantine => screens::quarantine(desktop, palette, cx),
            Page::History => screens::history(desktop, palette, cx),
            Page::Settings => screens::settings(desktop, palette, cx),
        }
    };
    TextStyle::Body.apply(
        div()
            .relative()
            .size_full()
            .flex()
            .flex_col()
            .font(desktop.font.clone())
            .bg(palette.color(ColorRole::Window))
            .text_color(palette.color(ColorRole::Text))
            .on_action(cx.listener(|this, _: &FocusNext, window, cx| {
                if this.program_menu.is_some() {
                    this.menu_step(true, window)
                } else {
                    window.focus_next()
                }
                cx.stop_propagation();
            }))
            .on_action(cx.listener(|this, _: &FocusPrevious, window, cx| {
                if this.program_menu.is_some() {
                    this.menu_step(false, window)
                } else {
                    window.focus_prev()
                }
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
                    .child(navigation::render(desktop, palette, compact, narrow, cx))
                    .child(
                        div()
                            .id(if desktop.page == Page::History {
                                if desktop.history.detail_id.is_some() {
                                    "history-detail-scroll"
                                } else {
                                    "history-list-page"
                                }
                            } else {
                                "page-scroll"
                            })
                            .flex_1()
                            .min_w_0()
                            .min_h_0()
                            .when(
                                !rules_active
                                    && desktop.page != Page::Programs
                                    && desktop.page != Page::Packages
                                    && desktop.page != Page::Portable
                                    && desktop.page != Page::Disk
                                    && desktop.page != Page::Startup
                                    && desktop.page != Page::Services
                                    && desktop.page != Page::Snapshots
                                    && desktop.page != Page::Quarantine
                                    && (desktop.page != Page::History
                                        || desktop.history.detail_id.is_some()),
                                |this| this.overflow_y_scroll(),
                            )
                            .when(
                                !rules_active
                                    && desktop.page == Page::History
                                    && desktop.history.detail_id.is_some(),
                                |this| this.track_scroll(&desktop.history_detail_scroll),
                            )
                            .when(
                                rules_active
                                    || desktop.page == Page::Programs
                                    || desktop.page == Page::Packages
                                    || desktop.page == Page::Portable
                                    || desktop.page == Page::Disk
                                    || desktop.page == Page::Startup
                                    || desktop.page == Page::Services
                                    || desktop.page == Page::Snapshots
                                    || desktop.page == Page::Quarantine
                                    || (desktop.page == Page::History
                                        && desktop.history.detail_id.is_none()),
                                |this| this.flex().flex_col().overflow_hidden(),
                            )
                            .p(px(geometry::CONTENT_PADDING))
                            .child(content),
                    ),
            )
            .when(
                desktop.snapshot_export.writing() || desktop.snapshot_export.receipt.is_some(),
                |this| this.child(screens::snapshot_export_status(desktop, palette, cx)),
            )
            .when(
                desktop.manual_capture.writing()
                    || desktop.manual_capture.receipt.is_some()
                    || desktop.snapshots.abandoning()
                    || desktop.snapshots.abandon_receipt.is_some(),
                |this| this.child(screens::manual_status(desktop, palette, cx)),
            )
            .child(status_bar(desktop, palette))
            .when(desktop.program_menu.is_some(), |this| {
                this.child(menu_overlay(desktop, window, palette, cx))
            }),
    )
}

fn menu_overlay(
    desktop: &Desktop,
    window: &Window,
    palette: Palette,
    cx: &Context<Desktop>,
) -> Div {
    let Some(menu) = &desktop.program_menu else {
        return div();
    };
    let v = window.viewport_size();
    let at = menu.at.clamp(
        &point(px(8.), px(8.)),
        &point(v.width - px(312.), v.height - px(280.)),
    );
    let items = MENU_ACTIONS
        .into_iter()
        .enumerate()
        .map(|(i, a)| {
            let (label, reason) = match a {
                ProgramMenuAction::Details => ("Сведения", ""),
                ProgramMenuAction::CopyPath => {
                    ("Копировать путь папки", "Нет актуальной известной папки.")
                }
                ProgramMenuAction::OpenFolder => {
                    ("Открыть папку", "Нет актуальной известной папки.")
                }
                ProgramMenuAction::Review => (
                    "Предварительная проверка",
                    "Требуется свежая сохранённая запись.",
                ),
            };
            let enabled = menu.enabled[i];
            ProgramMenuItem {
                action: a,
                label: label.into(),
                enabled,
                disabled_reason: (!enabled).then(|| reason.into()),
                focus: enabled.then(|| desktop.menu_focus[i].clone()),
            }
        })
        .collect::<Vec<_>>();
    let view = cx.weak_entity();
    div()
        .absolute()
        .size_full()
        .top(px(0.))
        .left(px(0.))
        .key_context("RustyClearProgramMenu")
        .on_action(cx.listener(|this, _: &CloseProgramMenu, w, cx| {
            this.close_program_menu(w, cx);
            cx.stop_propagation();
        }))
        .on_action(cx.listener(|this, _: &MenuNext, w, cx| {
            this.menu_step(true, w);
            cx.stop_propagation();
        }))
        .on_action(cx.listener(|this, _: &MenuPrevious, w, cx| {
            this.menu_step(false, w);
            cx.stop_propagation();
        }))
        .child(
            div()
                .id("context-menu-dismiss")
                .absolute()
                .size_full()
                .top(px(0.))
                .left(px(0.))
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|this, _, w, cx| {
                        this.close_program_menu(w, cx);
                        cx.stop_propagation();
                    }),
                )
                .on_mouse_down(
                    MouseButton::Right,
                    cx.listener(|this, _, w, cx| {
                        this.close_program_menu(w, cx);
                        cx.stop_propagation();
                    }),
                ),
        )
        .child(
            div()
                .absolute()
                .left(at.x)
                .top(at.y)
                .w(px(300.))
                .child(program_context_menu(&items, palette, move |a, w, cx| {
                    if let Some(view) = view.upgrade() {
                        view.update(cx, |this, cx| this.menu_action(a, w, cx));
                    }
                })),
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
    let phase = if desktop.loaded_scope.active {
        "Другой загруженный профиль · только чтение · только память"
    } else if desktop.closing_since.is_some()
        && desktop.shell.edited
        && matches!(desktop.storage.shell, ShellState::Error(_))
        && !desktop.storage.busy()
    {
        "Настройки не сохранены · закрытие через 5 с повторным нажатием"
    } else if desktop.closing_since.is_some() {
        "Сохранение перед выходом · повторное закрытие через 5 с — без гарантии"
    } else if desktop.page == Page::Settings && desktop.helper_diagnostics.loading() {
        "Проверяем защищённую установку помощника · только чтение"
    } else if desktop.page == Page::Settings && desktop.helper_diagnostics.busy() {
        "Ожидаем завершения отмены проверки помощника"
    } else if desktop.page == Page::History && desktop.history.loading() {
        "Читаем сохранённые записи журнала"
    } else if desktop.page == Page::History
        && matches!(
            &desktop.history.read,
            crate::history_state::HistoryRead::Error(_)
        )
    {
        "Не удалось прочитать записи журнала"
    } else if desktop.page == Page::History && desktop.history.copy_feedback.is_some() {
        "Код ошибки передан буферу обмена"
    } else if let Some(session) = &desktop.evidence.active {
        match session.phase {
            crate::evidence_scan::EvidencePhase::Preparing => {
                "Проверяем актуальность выбранного обзора"
            }
            crate::evidence_scan::EvidencePhase::Scanning => {
                "Читаем связанные объекты · только метаданные"
            }
            crate::evidence_scan::EvidencePhase::Saving => {
                "Сохраняем локальные сведения сканирования"
            }
            _ => "Связанные объекты · только просмотр",
        }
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
    } else if desktop.shell.dirty() || matches!(desktop.storage.shell, ShellState::Pending) {
        "Вид окна и меню ожидает сохранения"
    } else if matches!(desktop.storage.shell, ShellState::Error(_)) {
        "Вид окна и меню не подтверждён хранилищем"
    } else if matches!(desktop.storage.layout, LayoutState::Pending) {
        "Сохраняем вид таблицы"
    } else if matches!(desktop.storage.layout, LayoutState::Error(_)) {
        "Вид таблицы не подтверждён хранилищем"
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
