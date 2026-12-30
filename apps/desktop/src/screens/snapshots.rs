mod export;
mod manual;
pub(super) mod projection;
use super::{page_title, programs::visual_text};
use crate::{
    app::{CloseDetails, Command, Desktop, ListNext, ListOpen, ListPrevious, Page},
    snapshots::{SnapshotFilter, SnapshotSide},
    views::control,
};
pub(crate) use export::snapshot_export_status;
use gpui::{Context, Div, FocusHandle, SharedString, Stateful, Window, div, prelude::*, px};
pub(crate) use manual::manual_status;
use rustyclear_ui::{
    components::{ButtonState, ButtonVariant, button, snapshots as u},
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
pub(crate) fn snapshots(
    desktop: &Desktop,
    window: &Window,
    palette: Palette,
    cx: &Context<Desktop>,
) -> Div {
    if desktop.snapshot_export.visible() {
        return export::screen(desktop, palette, cx);
    }
    let state = &desktop.snapshots;
    let generation = state.generation();
    let enabled = !state.busy();
    let ui = (palette, cx);
    let mut screen = div()
        .key_context("RustyClearSnapshots")
        .flex()
        .flex_col()
        .flex_1()
        .min_h_0()
        .min_w_0()
        .gap(Spacing::S8.px())
        .on_action(cx.listener(|this, _: &CloseDetails, window, cx| {
            let generation = this.snapshots.generation();
            let command = if this.snapshots.busy() {
                Command::SnapshotCancel(generation)
            } else {
                Command::SnapshotBack(generation)
            };
            this.dispatch(command, window, cx);
            cx.stop_propagation();
        }))
        .child(page_title(
            "Снимки",
            "Сохранённые наблюдения и ручные снимки. Сравнение не запускает сканирование.",
            palette,
        ))
        .when_some(state.error, |this, error| {
            this.child(
                TextStyle::Body.apply(
                    div()
                        .whitespace_normal()
                        .text_color(palette.color(ColorRole::Warning))
                        .child(error),
                ),
            )
        })
        .when_some(state.notice, |this, notice| {
            this.child(TextStyle::Caption.apply(div().whitespace_normal().child(notice)))
        })
        .when_some(state.pending_label(), |this, label| {
            this.child(TextStyle::Caption.apply(div().whitespace_normal().child(label)))
        });
    let Some(target) = state.target.as_ref() else {
        return screen.child(TextStyle::Body.apply(div().whitespace_normal().child("Выберите сохранённую программу текущего пользователя в списке «Все программы», откройте её сведения и нажмите «Сохранённые снимки». Машинные и чужие регистрации недоступны.")))
        .child(action("snapshots-programs","К программам",ButtonVariant::Secondary,true,&desktop.snapshot_back_focus,Command::Open(Page::Programs),ui));
    };
    screen = screen.child(
        TextStyle::BodyEmphasis.apply(
            div()
                .whitespace_normal()
                .child(format!("Выбранная запись: {}", visual_text(&target.name))),
        ),
    );
    if state.manual_open {
        return manual::screen(desktop, palette, cx, screen);
    }
    if let Some(report) = state.report.as_ref() {
        let left = projection::header(&report.a);
        let right = projection::header(&report.b);
        screen = screen.child(
            TextStyle::Caption.apply(div().whitespace_normal().child(format!(
                "A: {} · {}  |  B: {} · {}",
                left.title, left.finished_at, right.title, right.finished_at
            ))),
        );
        let back = action(
            "snapshots-back",
            "Назад",
            ButtonVariant::Secondary,
            enabled,
            &desktop.snapshot_back_focus,
            Command::SnapshotBack(generation),
            ui,
        );
        if let Some(index) = state.inspected {
            return screen.child(back).child(
                div()
                    .id("snapshot-detail-scroll")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .child(report.entries.get(index).map_or_else(
                        || div().child("Запись не подтверждена."),
                        |entry| {
                            u::snapshot_diff_detail_panel(
                                &projection::detail(entry),
                                window.viewport_size().width >= px(1300.),
                                palette,
                            )
                        },
                    )),
            );
        }
        let summary = div()
            .flex()
            .flex_col()
            .gap(Spacing::S8.px())
            .child(u::snapshot_diff_summary_panel(
                &projection::counts(report.counts),
                projection::comparability(report.file_comparability),
                palette,
            ))
            .child(u::snapshot_coverage_panel(
                u::SnapshotSide::A,
                &projection::coverage(&report.a_coverage),
                palette,
            ))
            .child(u::snapshot_coverage_panel(
                u::SnapshotSide::B,
                &projection::coverage(&report.b_coverage),
                palette,
            ));
        screen = screen
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .gap(Spacing::S4.px())
                    .child(back)
                    .when(
                        desktop.snapshot_export_binding().is_some()
                            && !desktop.snapshot_export.busy()
                            && desktop.snapshot_export.receipt.is_none()
                            && desktop.native_scan_available(),
                        |this| {
                            this.child(action(
                                "snapshots-export",
                                "Экспорт отчёта…",
                                ButtonVariant::Secondary,
                                true,
                                &desktop.export_open_focus,
                                Command::ExportOpen(generation, report.a.id, report.b.id),
                                ui,
                            ))
                        },
                    ),
            )
            .child(
                div()
                    .id("snapshot-summary-scroll")
                    .max_h(px(160.))
                    .overflow_y_scroll()
                    .child(summary),
            )
            .child(
                div().flex().flex_wrap().gap(Spacing::S4.px()).children(
                    SnapshotFilter::ALL
                        .into_iter()
                        .enumerate()
                        .map(|(index, filter)| {
                            action(
                                [
                                    "snapshot-filter-all",
                                    "snapshot-filter-different",
                                    "snapshot-filter-only",
                                    "snapshot-filter-na",
                                    "snapshot-filter-same",
                                ][index],
                                filter.label(),
                                if state.filter == filter {
                                    ButtonVariant::Primary
                                } else {
                                    ButtonVariant::Secondary
                                },
                                enabled,
                                &desktop.snapshot_filter_focus[index],
                                Command::SnapshotFilter(generation, filter),
                                ui,
                            )
                        }),
                ),
            )
            .child(TextStyle::Caption.apply(div().child(format!(
                "Строк по фильтру: {} из {}",
                state.visible.len(),
                report.entries.len()
            ))));
        let table = u::snapshot_diff_table(
            state.visible.len(),
            state.diff_scroll.clone(),
            state.diff_horizontal.clone(),
            cx.processor(move |this, range: std::ops::Range<usize>, window, cx| {
                let state = &this.snapshots;
                if state.generation() != generation {
                    return Vec::new();
                }
                let Some(report) = state.report.as_ref() else {
                    return Vec::new();
                };
                range
                    .filter_map(|index| {
                        let actual = *state.visible.get(index)?;
                        let entry = report.entries.get(actual)?;
                        let selected = state.focused_diff == Some(actual);
                        let view = cx.weak_entity();
                        Some(u::snapshot_diff_row(
                            &projection::row(entry, actual),
                            index,
                            selected && this.snapshot_list_focus.is_focused(window),
                            selected,
                            palette,
                            !state.busy(),
                            move |clicked, window, cx| {
                                if clicked == index
                                    && let Some(view) = view.upgrade()
                                {
                                    view.update(cx, |this, cx| {
                                        this.snapshot_inspect_diff(generation, actual, window, cx)
                                    });
                                }
                            },
                        ))
                    })
                    .collect()
            }),
            palette,
        );
        return screen.child(focus_table(desktop, cx, palette, table, enabled));
    }
    screen = screen.child(
        div()
            .flex()
            .flex_wrap()
            .gap(Spacing::S4.px())
            .child(action(
                "snapshots-programs",
                "К программам",
                ButtonVariant::Secondary,
                true,
                &desktop.snapshot_back_focus,
                Command::Open(Page::Programs),
                ui,
            ))
            .child(action(
                "manual-open",
                "Сессии до/после",
                ButtonVariant::Secondary,
                enabled && state.sessions.is_some(),
                &desktop.manual_open_focus,
                Command::ManualSessionsOpen(generation),
                ui,
            ))
            .child(action(
                "manual-standalone",
                "Создать отдельный снимок",
                ButtonVariant::Primary,
                enabled
                    && desktop.manual_capture_available()
                    && state.can_capture(
                        generation,
                        rustyclear_storage::ManualSnapshotPurpose::Standalone,
                    ),
                &desktop.manual_standalone_focus,
                Command::ManualCaptureOpen(
                    generation,
                    rustyclear_storage::ManualSnapshotPurpose::Standalone,
                ),
                ui,
            ))
            .child(action(
                "snapshot-refresh",
                "Обновить список",
                ButtonVariant::Secondary,
                enabled,
                &desktop.snapshot_refresh_focus,
                Command::SnapshotRefresh(generation),
                ui,
            ))
            .child(action(
                "snapshot-prev",
                "Назад по страницам",
                ButtonVariant::Secondary,
                enabled && state.can_prev(),
                &desktop.snapshot_prev_focus,
                Command::SnapshotMove(generation, false),
                ui,
            ))
            .child(action(
                "snapshot-next",
                "Следующая страница",
                ButtonVariant::Secondary,
                enabled && state.can_next(),
                &desktop.snapshot_next_focus,
                Command::SnapshotMove(generation, true),
                ui,
            ))
            .when(state.busy() && !state.cancel_requested(), |this| {
                this.child(action(
                    "snapshot-cancel",
                    "Отменить запрос",
                    ButtonVariant::Secondary,
                    true,
                    &desktop.snapshot_compare_focus,
                    Command::SnapshotCancel(generation),
                    ui,
                ))
            }),
    );
    let a = state.a.as_ref().map(projection::header);
    let b = state.b.as_ref().map(projection::header);
    let mut choices = div()
        .flex()
        .flex_col()
        .gap(Spacing::S4.px())
        .child(
            div()
                .flex()
                .gap(Spacing::S8.px())
                .child(div().flex_1().min_w_0().child(u::snapshot_side_panel(
                    u::SnapshotSide::A,
                    a.as_ref(),
                    palette,
                )))
                .child(div().flex_1().min_w_0().child(u::snapshot_side_panel(
                    u::SnapshotSide::B,
                    b.as_ref(),
                    palette,
                ))),
        )
        .child(u::snapshot_compare_consent_panel(palette));
    if let Some(candidate) = state.candidate {
        choices = choices.child(
            TextStyle::Caption.apply(div().child(format!("Выбранная строка: {}", candidate.id))),
        );
        screen = screen.child(
            div()
                .flex()
                .flex_wrap()
                .gap(Spacing::S4.px())
                .child(action(
                    "snapshot-choose-a",
                    "Выбрать A",
                    ButtonVariant::Secondary,
                    enabled && state.b.is_none_or(|b| b.id != candidate.id),
                    &desktop.snapshot_a_focus,
                    Command::SnapshotChoose(generation, candidate.id, SnapshotSide::A),
                    ui,
                ))
                .child(action(
                    "snapshot-choose-b",
                    "Выбрать B",
                    ButtonVariant::Secondary,
                    enabled && state.a.is_none_or(|a| a.id != candidate.id),
                    &desktop.snapshot_b_focus,
                    Command::SnapshotChoose(generation, candidate.id, SnapshotSide::B),
                    ui,
                )),
        );
    }
    if let (Some(a), Some(b)) = (state.a, state.b)
        && !state.busy()
    {
        screen = screen.child(action(
            "snapshot-compare",
            "Сравнить сохранённые снимки",
            ButtonVariant::Primary,
            enabled && state.can_compare(),
            &desktop.snapshot_compare_focus,
            Command::SnapshotCompare(generation, a.id, b.id),
            ui,
        ));
    }
    screen = screen.child(
        div()
            .id("snapshot-choices-scroll")
            .max_h(px(132.))
            .overflow_y_scroll()
            .child(choices),
    );
    let Some(page) = state.page.as_ref() else {
        return screen.child(
            TextStyle::Caption
                .apply(div().child("Страница сохранённых наблюдений ещё не получена.")),
        );
    };
    screen = screen.child(TextStyle::Caption.apply(div().child(format!(
        "Страница {} · проверено записей: {} · показано: {}{}",
        state.number(),
        page.examined,
        page.entries.len(),
        if page.next.is_some() {
            " · есть продолжение"
        } else {
            ""
        }
    ))));
    let table = u::snapshot_choice_table(
        page.entries.len(),
        state.choice_scroll.clone(),
        state.choice_horizontal.clone(),
        cx.processor(move |this, range: std::ops::Range<usize>, window, cx| {
            let state = &this.snapshots;
            if state.generation() != generation {
                return Vec::new();
            }
            let Some(page) = state.page.as_ref() else {
                return Vec::new();
            };
            range
                .filter_map(|index| {
                    let choice = page.entries.get(index)?;
                    let id = choice.id;
                    let selected = state.candidate == Some(*choice);
                    let view = cx.weak_entity();
                    Some(u::snapshot_choice_row(
                        &projection::header(choice),
                        index,
                        u::SnapshotChoiceRowState {
                            focused: selected && this.snapshot_list_focus.is_focused(window),
                            selected,
                            side_a: state.a.is_some_and(|a| a.id == id),
                            side_b: state.b.is_some_and(|b| b.id == id),
                            interactive: !state.busy(),
                        },
                        palette,
                        move |clicked, window, cx| {
                            if clicked == index
                                && let Some(view) = view.upgrade()
                            {
                                view.update(cx, |this, cx| {
                                    this.snapshot_inspect_choice(generation, id, window, cx)
                                });
                            }
                        },
                    ))
                })
                .collect()
        }),
        palette,
    );
    screen.child(focus_table(desktop, cx, palette, table, enabled))
}
fn focus_table(
    desktop: &Desktop,
    cx: &Context<Desktop>,
    palette: Palette,
    table: Div,
    enabled: bool,
) -> Stateful<Div> {
    div()
        .id("snapshot-list-focus")
        .flex_1()
        .min_h_0()
        .min_w_0()
        .flex()
        .flex_col()
        .border_1()
        .border_color(palette.color(ColorRole::Border))
        .focus(move |style| style.border_color(palette.color(ColorRole::Focus)))
        .track_focus(&desktop.snapshot_list_focus)
        .tab_stop(enabled)
        .key_context("RustyClearSnapshotList")
        .on_action(cx.listener(|this, _: &ListNext, _, cx| {
            this.snapshot_step(true, cx);
            cx.stop_propagation();
        }))
        .on_action(cx.listener(|this, _: &ListPrevious, _, cx| {
            this.snapshot_step(false, cx);
            cx.stop_propagation();
        }))
        .on_action(cx.listener(|this, _: &ListOpen, window, cx| {
            this.snapshot_open_focused(window, cx);
            cx.stop_propagation();
        }))
        .child(table)
}
