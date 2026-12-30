//! One explicitly selected saved observation, not a live disk scan or cleanup.
mod projection;
use super::{page_title, programs::visual_text, snapshots::projection as saved};
use crate::{
    app::{CloseDetails, Command, Desktop, ListNext, ListOpen, ListPrevious, Page},
    disk_analysis::{DiskSort, DiskViewMode},
    views::control,
};
use gpui::{Context, Div, FocusHandle, SharedString, Stateful, Window, div, prelude::*, px};
use rustyclear_domain::DiskAnalysis;
use rustyclear_ui::{
    components::{ButtonState, ButtonVariant, button, disk_analysis as u},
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
pub(crate) fn disk_analysis(desktop: &Desktop, palette: Palette, cx: &Context<Desktop>) -> Div {
    let state = &desktop.disk;
    let generation = state.generation();
    let ready = !state.busy();
    let ui = (palette, cx);
    let mut screen=div().key_context("RustyClearDisk").flex().flex_col().flex_1().min_h_0().min_w_0().gap(Spacing::S8.px())
        .on_action(cx.listener(|this,_:&CloseDetails,window:&mut Window,cx|{let generation=this.disk.generation();let command=if this.disk.busy(){Command::DiskCancel(generation)}else{Command::DiskBack(generation)};this.dispatch(command,window,cx);cx.stop_propagation();}))
        .child(page_title("Диск · сохранённое наблюдение","Исторические метаданные одного выбранного приложения. Нет нового сканирования, оценки свободного места или очистки.",palette))
        .when_some(state.error,|this,error|this.child(TextStyle::Body.apply(div().whitespace_normal().text_color(palette.color(ColorRole::Warning)).child(error))))
        .when_some(state.notice,|this,notice|this.child(TextStyle::Caption.apply(div().whitespace_normal().child(notice))))
        .when_some(state.pending_label(),|this,label|this.child(TextStyle::Caption.apply(div().whitespace_normal().child(label))));
    let Some(target) = state.target.as_ref() else {
        return screen.child(TextStyle::Body.apply(div().whitespace_normal().child("Выберите сохранённую программу текущего пользователя в списке «Все программы», откройте её сведения и нажмите «Диск · сохранённые наблюдения». Машинные и чужие регистрации недоступны."))).child(action("disk-programs","К программам",ButtonVariant::Secondary,true,&desktop.disk_back_focus,Command::Open(Page::Programs),ui));
    };
    screen = screen.child(
        TextStyle::BodyEmphasis.apply(
            div()
                .whitespace_normal()
                .child(format!("Выбранная запись: {}", visual_text(&target.name))),
        ),
    );
    if let Some(report) = state.report.as_ref() {
        let source = saved::header(&report.choice);
        let back = action(
            "disk-back",
            "Назад",
            ButtonVariant::Secondary,
            ready,
            &desktop.disk_back_focus,
            Command::DiskBack(generation),
            ui,
        );
        screen = screen
            .child(
                TextStyle::Caption.apply(div().whitespace_normal().child(format!(
                    "Наблюдение: {} · {}",
                    source.title, source.finished_at
                ))),
            )
            .child(back);
        let counts = projection::counts(report.counts);
        let coverage = u::disk_coverage_panel(&saved::coverage(&report.coverage), palette);
        let observed = match &report.analysis {
            DiskAnalysis::Observed(observed) => observed,
            DiskAnalysis::Unavailable(reason) => {
                return screen.child(
                    div()
                        .id("disk-unavailable-scroll")
                        .flex_1()
                        .min_h_0()
                        .overflow_y_scroll()
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .gap(Spacing::S8.px())
                                .child(u::disk_source_panel(&source, palette))
                                .child(u::disk_analysis_unavailable_panel(
                                    projection::reason(*reason),
                                    &counts,
                                    palette,
                                ))
                                .child(coverage),
                        ),
                );
            }
        };
        if let Some(index) = state.inspected {
            let detail = match state.mode {
                DiskViewMode::Files => observed.files.get(index).map(|row| {
                    u::disk_file_detail_panel(&projection::file(row, observed), palette)
                }),
                DiskViewMode::Branches => observed
                    .branches
                    .get(index)
                    .map(|row| u::disk_branch_detail_panel(&projection::branch(row), palette)),
            };
            return screen.child(
                div()
                    .id("disk-detail-scroll")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .child(detail.unwrap_or_else(|| div().child("Запись больше не подтверждена."))),
            );
        }
        screen = screen
            .child(
                div()
                    .id("disk-summary-scroll")
                    .max_h(px(180.))
                    .overflow_y_scroll()
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(Spacing::S8.px())
                            .child(u::disk_analysis_summary_panel(
                                &projection::observation(observed),
                                &counts,
                                palette,
                            ))
                            .child(coverage)
                            .child(u::disk_source_panel(&source, palette)),
                    ),
            )
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .gap(Spacing::S4.px())
                    .children(
                        [DiskViewMode::Files, DiskViewMode::Branches]
                            .into_iter()
                            .enumerate()
                            .map(|(index, mode)| {
                                action(
                                    ["disk-files", "disk-branches"][index],
                                    ["Файлы", "Ветви"][index],
                                    if state.mode == mode {
                                        ButtonVariant::Primary
                                    } else {
                                        ButtonVariant::Secondary
                                    },
                                    ready,
                                    &desktop.disk_mode_focus[index],
                                    Command::DiskMode(generation, mode),
                                    ui,
                                )
                            }),
                    )
                    .children(
                        [DiskSort::Allocated, DiskSort::Logical]
                            .into_iter()
                            .enumerate()
                            .map(|(index, sort)| {
                                action(
                                    ["disk-sort-allocated", "disk-sort-logical"][index],
                                    sort.label(),
                                    if state.sort == sort {
                                        ButtonVariant::Primary
                                    } else {
                                        ButtonVariant::Secondary
                                    },
                                    ready,
                                    &desktop.disk_sort_focus[index],
                                    Command::DiskSort(generation, sort),
                                    ui,
                                )
                            }),
                    ),
            )
            .child(TextStyle::Caption.apply(div().child(format!(
                "Строк: {} · по известным значениям, неизвестные отдельно в конце",
                state.visible.len()
            ))));
        let table = match state.mode {
            DiskViewMode::Files => u::disk_file_table(
                state.visible.len(),
                state.row_scroll.clone(),
                state.row_horizontal.clone(),
                cx.processor(move |this, range: std::ops::Range<usize>, window, cx| {
                    let state = &this.disk;
                    if state.generation() != generation || state.mode != DiskViewMode::Files {
                        return Vec::new();
                    }
                    let Some(observed) = state.observation() else {
                        return Vec::new();
                    };
                    range
                        .filter_map(|index| {
                            let actual = *state.visible.get(index)?;
                            let row = observed.files.get(actual)?;
                            let selected = state.focused == Some(actual);
                            let view = cx.weak_entity();
                            Some(u::disk_file_row(
                                &projection::file(row, observed),
                                index,
                                selected && this.disk_list_focus.is_focused(window),
                                selected,
                                palette,
                                !state.busy(),
                                move |clicked, window, cx| {
                                    if clicked == index
                                        && let Some(view) = view.upgrade()
                                    {
                                        view.update(cx, |this, cx| {
                                            this.disk_inspect(generation, actual, window, cx)
                                        });
                                    }
                                },
                            ))
                        })
                        .collect()
                }),
                palette,
            ),
            DiskViewMode::Branches => u::disk_branch_table(
                state.visible.len(),
                state.row_scroll.clone(),
                state.row_horizontal.clone(),
                cx.processor(move |this, range: std::ops::Range<usize>, window, cx| {
                    let state = &this.disk;
                    if state.generation() != generation || state.mode != DiskViewMode::Branches {
                        return Vec::new();
                    }
                    let Some(observed) = state.observation() else {
                        return Vec::new();
                    };
                    range
                        .filter_map(|index| {
                            let actual = *state.visible.get(index)?;
                            let row = observed.branches.get(actual)?;
                            let selected = state.focused == Some(actual);
                            let view = cx.weak_entity();
                            Some(u::disk_branch_row(
                                &projection::branch(row),
                                index,
                                selected && this.disk_list_focus.is_focused(window),
                                selected,
                                palette,
                                !state.busy(),
                                move |clicked, window, cx| {
                                    if clicked == index
                                        && let Some(view) = view.upgrade()
                                    {
                                        view.update(cx, |this, cx| {
                                            this.disk_inspect(generation, actual, window, cx)
                                        });
                                    }
                                },
                            ))
                        })
                        .collect()
                }),
                palette,
            ),
        };
        return screen.child(focus_table(desktop, cx, palette, table, ready));
    }
    let actions = div()
        .flex()
        .flex_wrap()
        .gap(Spacing::S4.px())
        .child(action(
            "disk-programs",
            "К программам",
            ButtonVariant::Secondary,
            true,
            &desktop.disk_back_focus,
            Command::Open(Page::Programs),
            ui,
        ))
        .child(action(
            "disk-refresh",
            "Обновить список",
            ButtonVariant::Secondary,
            ready,
            &desktop.disk_refresh_focus,
            Command::DiskRefresh(generation),
            ui,
        ))
        .child(action(
            "disk-prev",
            "Предыдущая страница",
            ButtonVariant::Secondary,
            ready && state.can_prev(),
            &desktop.disk_prev_focus,
            Command::DiskMove(generation, false),
            ui,
        ))
        .child(action(
            "disk-next",
            "Следующая страница",
            ButtonVariant::Secondary,
            ready && state.can_next(),
            &desktop.disk_next_focus,
            Command::DiskMove(generation, true),
            ui,
        ))
        .when(state.busy() && !state.cancel_requested(), |this| {
            this.child(action(
                "disk-cancel",
                "Отменить запрос",
                ButtonVariant::Secondary,
                true,
                &desktop.disk_analyze_focus,
                Command::DiskCancel(generation),
                ui,
            ))
        })
        .when_some(state.choice.filter(|_| ready), |this, choice| {
            this.child(action(
                "disk-analyze",
                "Анализировать наблюдение",
                ButtonVariant::Primary,
                true,
                &desktop.disk_analyze_focus,
                Command::DiskAnalyze(generation, choice.id),
                ui,
            ))
        });
    screen = screen.child(actions).child(
        div()
            .id("disk-consent-scroll")
            .max_h(px(132.))
            .overflow_y_scroll()
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(Spacing::S4.px())
                    .when_some(state.choice.as_ref().map(saved::header), |this, header| {
                        this.child(u::disk_source_panel(&header, palette))
                    })
                    .child(u::disk_analysis_consent_panel(palette)),
            ),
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
    let table = u::disk_choice_table(
        page.entries.len(),
        state.choice_scroll.clone(),
        state.choice_horizontal.clone(),
        cx.processor(move |this, range: std::ops::Range<usize>, window, cx| {
            let state = &this.disk;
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
                    let selected = state.choice == Some(*choice);
                    let view = cx.weak_entity();
                    Some(u::disk_choice_row(
                        &saved::header(choice),
                        index,
                        selected && this.disk_list_focus.is_focused(window),
                        selected,
                        palette,
                        !state.busy(),
                        move |clicked, window, cx| {
                            if clicked == index
                                && let Some(view) = view.upgrade()
                            {
                                view.update(cx, |this, cx| {
                                    this.disk_select(generation, id, window, cx)
                                });
                            }
                        },
                    ))
                })
                .collect()
        }),
        palette,
    );
    screen.child(focus_table(desktop, cx, palette, table, ready))
}
fn focus_table(
    desktop: &Desktop,
    cx: &Context<Desktop>,
    palette: Palette,
    table: Div,
    enabled: bool,
) -> Stateful<Div> {
    div()
        .id("disk-list-focus")
        .flex_1()
        .min_h_0()
        .min_w_0()
        .flex()
        .flex_col()
        .border_1()
        .border_color(palette.color(ColorRole::Border))
        .focus(move |style| style.border_color(palette.color(ColorRole::Focus)))
        .track_focus(&desktop.disk_list_focus)
        .tab_stop(enabled)
        .key_context("RustyClearDiskList")
        .on_action(cx.listener(|this, _: &ListNext, _, cx| {
            this.disk_step(true, cx);
            cx.stop_propagation();
        }))
        .on_action(cx.listener(|this, _: &ListPrevious, _, cx| {
            this.disk_step(false, cx);
            cx.stop_propagation();
        }))
        .on_action(cx.listener(|this, _: &ListOpen, window, cx| {
            this.disk_open_focused(window, cx);
            cx.stop_propagation();
        }))
        .child(table)
}
