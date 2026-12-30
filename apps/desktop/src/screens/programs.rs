use super::{banner, history::utc_label, page_title};
use crate::{
    app::{
        CloseDetails, Command, CopyProgramPath, Desktop, FocusSearch, ListExtendNext,
        ListExtendPrevious, ListNext, ListOpen, ListPrevious, ListSelectAll, ListToggle,
        OpenProgramMenu,
    },
    inventory::{
        Inventory, ScanPhase,
        query::{Filter, IndexedApplication, kind_label, scope_label},
    },
    storage_worker::LayoutState,
    views::control,
};
use gpui::{Div, ElementId, SharedString, Stateful, Window, div, prelude::*, px};
use rustyclear_domain::{
    Architecture, InstallationSource, InstallationType, MetadataSource, Protection, SignatureStatus,
};
use rustyclear_engine::inventory::{DiscoverySource, DiscoveryStatus, SourceStatus};
use rustyclear_storage::{InventorySource, RegistrationField, RegistrationFlag, RegistrationState};
use rustyclear_ui::{
    assets::IconName,
    components::{
        ButtonState, ButtonVariant, button,
        programs::{
            ProgramColumn, ProgramDetailField, ProgramDetailsData, ProgramIcon, ProgramRowData,
            ProgramRowState, program_details, program_header, program_row, programs_table,
        },
    },
    theme::{ColorRole, Density, Palette, Spacing, TextStyle, geometry},
};
use rustyclear_windows::metadata::{AssociationSource, SupplementalStatus};

pub(crate) fn programs(
    desktop: &Desktop,
    window: &Window,
    palette: Palette,
    cx: &Context<Desktop>,
) -> Div {
    if desktop.evidence.active.is_some() {
        return super::evidence::evidence_screen(desktop, window, palette, cx);
    }
    if desktop.review.active.is_some() {
        return super::review::review_screen(desktop, palette, cx);
    }
    let inventory = &desktop.inventory;
    let busy = inventory.busy();
    let scan_available = desktop.native_scan_available();
    let refresh = button(
        "inventory-refresh",
        "Обновить список",
        ButtonVariant::Primary,
        if !scan_available {
            ButtonState::Disabled
        } else if busy {
            ButtonState::Loading
        } else {
            ButtonState::Enabled
        },
        palette,
    );
    let refresh = if !scan_available {
        refresh
    } else if busy {
        refresh.track_focus(&desktop.refresh_focus).tab_stop(true)
    } else {
        control(refresh, &desktop.refresh_focus, Command::Refresh, cx)
    };
    let actions = div()
        .flex()
        .flex_wrap()
        .items_center()
        .gap(Spacing::S8.px())
        .child(refresh)
        .child(if busy {
            button(
                "loaded-profile-mode",
                "Другой профиль",
                ButtonVariant::Secondary,
                ButtonState::Disabled,
                palette,
            )
        } else {
            control(
                button(
                    "loaded-profile-mode",
                    "Другой профиль",
                    ButtonVariant::Secondary,
                    ButtonState::Enabled,
                    palette,
                ),
                &desktop.loaded_scope_open_focus,
                Command::EnterLoadedScope,
                cx,
            )
        })
        .when(inventory.scanning(), |this| {
            let state = if inventory.phase == ScanPhase::Cancelling {
                ButtonState::Loading
            } else {
                ButtonState::Enabled
            };
            let cancel = button(
                "cancel-inventory",
                "Отменить",
                ButtonVariant::Secondary,
                state,
                palette,
            );
            this.child(if state == ButtonState::Enabled {
                control(cancel, &desktop.cancel_focus, Command::CancelScan, cx)
            } else {
                cancel.track_focus(&desktop.cancel_focus).tab_stop(true)
            })
        });
    let title = div()
        .flex()
        .items_start()
        .justify_between()
        .gap(Spacing::S8.px())
        .child(page_title(
            "Программы",
            "Win32 и MSI · локальный каталог, только чтение Windows.",
            palette,
        ))
        .child(actions);
    let toolbar = div()
        .flex()
        .flex_col()
        .gap(Spacing::S8.px())
        .child(desktop.search.clone())
        .child(
            div().flex().flex_wrap().gap(Spacing::S4.px()).children(
                Filter::ALL
                    .into_iter()
                    .zip(&desktop.filter_focus)
                    .enumerate()
                    .map(|(index, (filter, focus))| {
                        let id = [
                            "filter-kind",
                            "filter-architecture",
                            "filter-scope",
                            "filter-size",
                            "filter-protection",
                            "filter-system-component",
                        ][index];
                        control(
                            button(
                                id,
                                inventory.query.filter_label(filter),
                                ButtonVariant::Secondary,
                                ButtonState::Enabled,
                                palette,
                            ),
                            focus,
                            Command::CycleFilter(filter),
                            cx,
                        )
                    }),
            ),
        )
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap(Spacing::S8.px())
                .child(
                    TextStyle::Caption.apply(
                        div()
                            .text_color(palette.color(ColorRole::TextSecondary))
                            .child(if inventory.query_running {
                                "Фильтруем список… пока показан предыдущий результат.".to_owned()
                            } else {
                                format!(
                                    "Показано {} из {} · выбрано {}",
                                    inventory.visible.len(),
                                    inventory.catalog.len(),
                                    inventory.selection.selected.len()
                                )
                            }),
                    ),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(Spacing::S4.px())
                        .when(!inventory.selection.selected.is_empty(), |this| {
                            this.child(control(
                                button(
                                    "clear-selection",
                                    "Снять выбор",
                                    ButtonVariant::Ghost,
                                    ButtonState::Enabled,
                                    palette,
                                ),
                                &desktop.selection_focus,
                                Command::ClearSelection,
                                cx,
                            ))
                        })
                        .child(control(
                            button(
                                "sort-programs",
                                format!(
                                    "Сорт.: {} {}",
                                    inventory.query.sort.column.label(),
                                    if inventory.query.sort.descending {
                                        "↓"
                                    } else {
                                        "↑"
                                    }
                                ),
                                ButtonVariant::Ghost,
                                ButtonState::Enabled,
                                palette,
                            ),
                            &desktop.sort_focus,
                            Command::CycleSort,
                            cx,
                        ))
                        .child(control(
                            button(
                                "coverage-details",
                                if inventory.show_coverage {
                                    "Скрыть источники"
                                } else {
                                    "Источники"
                                },
                                ButtonVariant::Ghost,
                                ButtonState::Enabled,
                                palette,
                            ),
                            &desktop.coverage_focus,
                            Command::ToggleCoverage,
                            cx,
                        )),
                ),
        );
    let toolbar = toolbar
        .child(layout_controls(desktop, palette, cx))
        .when_some(desktop.path_actions.message, |this, message| {
            this.child(TextStyle::Caption.apply(div().child(message)))
        });
    let details = inventory.inspected().map(|row| {
        let data=detail_data(row,desktop.icons.peek(row.application.id));
        let view = cx.weak_entity();
 let resize_view=cx.weak_entity();
        let review_ready = inventory.review_target().is_some_and(|target| desktop.review.eligible(&target));
        div()
            .key_context("RustyClearDetails")
            .w(px(f32::from(inventory.layout.inspector_width)))
            .max_w_full()
            .min_h_0()
            .flex_shrink_0()
            .flex()
            .flex_col()
            .gap(Spacing::S8.px())
            .child(program_details(
                &data,
                palette,
 f32::from(inventory.layout.inspector_width),
                &desktop.details_focus,
                move |window, cx| {
                    if let Some(view) = view.upgrade() {
                        view.update(cx, |this, cx| this.close_details(window, cx));
                    }
                },
 move|e,window,cx|{if let Some(view)=resize_view.upgrade(){view.update(cx,|this,cx|this.resize_inspector(e,window,cx));}},
            ).flex_1().min_h_0())
            .when_some(desktop.snapshot_selected().filter(|app|app.key.id==row.application.id),|this,app|this.child(control(button("app-snapshots","Сохранённые снимки",ButtonVariant::Secondary,ButtonState::Enabled,palette),&desktop.snapshot_open_focus,Command::OpenSnapshots(app.key),cx)))
            .when_some(desktop.snapshot_selected().filter(|app|app.key.id==row.application.id),|this,app|this.child(control(button("app-disk","Диск · сохранённые наблюдения",ButtonVariant::Secondary,ButtonState::Enabled,palette),&desktop.disk_open_focus,Command::OpenDisk(app.key),cx)))
            .child(if review_ready {
                div().flex_shrink_0().child(control(
                    button("preview-app", "Предварительная проверка", ButtonVariant::Secondary, ButtonState::Enabled, palette),
                    &desktop.review_open_focus, Command::StartReview, cx,
                ))
                .child(TextStyle::Caption.apply(div().text_color(palette.color(ColorRole::TextSecondary)).child("Только сверка локальной записи и условий безопасности.")))
            } else {
                TextStyle::Caption.apply(div().flex_shrink_0().text_color(palette.color(ColorRole::TextSecondary)).child("Предварительная проверка требует свежей, сохранённой записи. Обновите список программ."))
            })
    });
    // On small windows the inspector is a separate detail surface. The actual
    // catalog remains in state, and closing details restores focus to the list.
    let narrow = window.viewport_size().width < px(geometry::INSPECTOR_OVERLAY_THRESHOLD);
    let mut content = div()
        .flex()
        .flex_col()
        .flex_1()
        .min_h_0()
        .gap(Spacing::S8.px())
        .key_context("RustyClearPrograms")
        .on_action(cx.listener(|this, _: &FocusSearch, window, cx| {
            this.focus_search(window, cx);
            cx.stop_propagation();
        }))
        .on_action(cx.listener(|this, _: &CloseDetails, window, cx| {
            this.escape_programs(window, cx);
            cx.stop_propagation();
        }));
    let details = match (narrow, details) {
        (true, Some(details)) => {
            return content.child(div().flex().flex_1().min_h_0().justify_end().child(details));
        }
        (_, details) => details,
    };
    let table = table(desktop, palette, cx);
    content = content
        .child(title)
        .child(phase_panel(inventory, palette))
        .child(toolbar);
    if inventory.show_coverage {
        content = content.child(coverage_panel(inventory, palette));
    }
    content.child(
        div()
            .flex()
            .flex_1()
            .min_h_0()
            .gap(Spacing::S12.px())
            .child(table)
            .when_some(details, |this, details| this.child(details)),
    )
}

fn layout_controls(desktop: &Desktop, palette: Palette, cx: &Context<Desktop>) -> Div {
    let inv = &desktop.inventory;
    let enabled = !matches!(desktop.storage.layout, LayoutState::Loading);
    let state = if enabled {
        ButtonState::Enabled
    } else {
        ButtonState::Disabled
    };
    let ctrl = |id: &'static str, label: &'static str, focus: &gpui::FocusHandle, command| {
        let b = button(id, label, ButtonVariant::Ghost, state, palette);
        if enabled {
            control(b, focus, command, cx)
        } else {
            b
        }
    };
    let status = match &desktop.storage.layout {
        LayoutState::Loading => "Загружаем вид".into(),
        LayoutState::Pending => "Сохраняем вид".into(),
        LayoutState::Saved => "Вид сохранён".into(),
        LayoutState::Error(e) => format!("Вид не сохранён: {e}"),
    };
    div()
        .flex()
        .flex_col()
        .gap(Spacing::S4.px())
        .child(
            div()
                .flex()
                .flex_wrap()
                .items_center()
                .gap(Spacing::S4.px())
                .child(ctrl(
                    "columns-toggle",
                    if inv.layout.show_columns {
                        "Скрыть колонки"
                    } else {
                        "Колонки"
                    },
                    &desktop.columns_focus,
                    Command::ToggleColumns,
                ))
                .child(ctrl(
                    "density-toggle",
                    if inv.layout.density == Density::Standard {
                        "Строки: обычные"
                    } else {
                        "Строки: компактные"
                    },
                    &desktop.density_focus,
                    Command::ToggleDensity,
                ))
                .child(ctrl(
                    "layout-reset",
                    "Сбросить вид",
                    &desktop.reset_layout_focus,
                    Command::ResetLayout,
                ))
                .when(
                    matches!(desktop.storage.layout, LayoutState::Error(_)),
                    |this| {
                        this.child(ctrl(
                            "layout-retry",
                            "Повторить сохранение",
                            &desktop.retry_layout_focus,
                            Command::RetryLayoutSave,
                        ))
                    },
                )
                .child(TextStyle::Caption.apply(div().child(status))),
        )
        .when(inv.layout.show_columns, |this| {
            this.child(
                div()
                    .flex()
                    .flex_wrap()
                    .gap(Spacing::S4.px())
                    .child("Имя: всегда")
                    .children(ProgramColumn::ALL.into_iter().skip(1).map(|c| {
                        let id = [
                            "column-name",
                            "column-version",
                            "column-type",
                            "column-size",
                            "column-date",
                            "column-scope",
                        ][c.index()];
                        let b = button(
                            id,
                            format!(
                                "{}: {}",
                                c.label(),
                                if inv.columns.is_visible(c) {
                                    "показано"
                                } else {
                                    "скрыто"
                                }
                            ),
                            ButtonVariant::Secondary,
                            state,
                            palette,
                        );
                        if enabled {
                            control(
                                b,
                                &desktop.column_focus[c.index()],
                                Command::ToggleColumn(c),
                                cx,
                            )
                        } else {
                            b
                        }
                    })),
            )
        })
}
fn table(desktop: &Desktop, palette: Palette, cx: &Context<Desktop>) -> Stateful<Div> {
    let inventory = &desktop.inventory;
    let list = if inventory.visible.is_empty() {
        let text = if inventory.query_running {
            "Подготавливаем результаты."
        } else if inventory.phase == ScanPhase::Idle {
            "Нажмите «Обновить список», чтобы получить установленные Win32/MSI-программы."
        } else if inventory.busy() {
            "Ожидаем результаты обнаружения."
        } else if !inventory.catalog.is_empty() {
            "По текущему запросу ничего не найдено."
        } else if inventory.phase == ScanPhase::Ready {
            "В проверенных источниках записей о программах не найдено."
        } else {
            "Доступного результата пока нет."
        };
        div()
            .flex()
            .flex_1()
            .min_h_0()
            .items_center()
            .justify_center()
            .text_color(palette.color(ColorRole::TextSecondary))
            .child(
                TextStyle::Body.apply(div().p(Spacing::S16.px()).whitespace_normal().child(text)),
            )
    } else {
        let view = cx.weak_entity();
        let resize_view = cx.weak_entity();
        let header = program_header(
            &inventory.columns,
            inventory.query.sort,
            palette,
            move |column, window, cx| {
                if let Some(view) = view.upgrade() {
                    view.update(cx, |this, cx| this.sort_programs(column, window, cx));
                }
            },
            move |e, window, cx| {
                if let Some(view) = resize_view.upgrade() {
                    view.update(cx, |this, cx| this.resize_column(e, window, cx));
                }
            },
        );
        programs_table(
            &inventory.columns,
            header,
            inventory.visible.len(),
            inventory.scroll.clone(),
            inventory.horizontal.clone(),
            cx.processor(move |this, range: std::ops::Range<usize>, window, cx| {
                let mut rows = Vec::with_capacity(range.len());
                for index in range {
                    let icon = this.program_icon(index, window, cx);
                    let Some(row) = this.inventory.row(index) else {
                        continue;
                    };
                    let id = row.application.id;
                    let data = row_data(row, icon);
                    let selection = &this.inventory.selection;
                    let state = ProgramRowState {
                        selected: selection.selected.contains(&id),
                        density: this.inventory.layout.density,
                        focused: selection.focused == Some(id)
                            && this.table_focus.is_focused(window),
                    };
                    let view = cx.weak_entity();
                    rows.push(program_row(
                        &data,
                        &this.inventory.columns,
                        state,
                        palette,
                        move |event, window, cx| {
                            if let Some(view) = view.upgrade() {
                                view.update(cx, |this, cx| this.program_row(id, event, window, cx));
                            }
                        },
                    ));
                }
                rows
            }),
            palette,
        )
    };
    div()
        .id("program-list-focus")
        .flex()
        .flex_col()
        .flex_1()
        .min_h_0()
        .min_w_0()
        .key_context("RustyClearProgramsList")
        .track_focus(&desktop.table_focus)
        .tab_stop(true)
        .border_2()
        .border_color(palette.color(ColorRole::Window).opacity(0.))
        .focus(move |style| style.border_color(palette.color(ColorRole::Focus)))
        .on_action(cx.listener(|this, _: &ListNext, window, cx| {
            if !this.table_focus.is_focused(window) {
                return;
            }
            this.list_step(true, false, cx);
            cx.stop_propagation();
        }))
        .on_action(cx.listener(|this, _: &ListPrevious, window, cx| {
            if !this.table_focus.is_focused(window) {
                return;
            }
            this.list_step(false, false, cx);
            cx.stop_propagation();
        }))
        .on_action(cx.listener(|this, _: &ListExtendNext, window, cx| {
            if !this.table_focus.is_focused(window) {
                return;
            }
            this.list_step(true, true, cx);
            cx.stop_propagation();
        }))
        .on_action(cx.listener(|this, _: &ListExtendPrevious, window, cx| {
            if !this.table_focus.is_focused(window) {
                return;
            }
            this.list_step(false, true, cx);
            cx.stop_propagation();
        }))
        .on_action(cx.listener(|this, _: &ListToggle, window, cx| {
            if !this.table_focus.is_focused(window) {
                return;
            }
            this.inventory.toggle_focused();
            cx.notify();
            cx.stop_propagation();
        }))
        .on_action(cx.listener(|this, _: &ListOpen, window, cx| {
            if !this.table_focus.is_focused(window) {
                return;
            }
            this.open_focused(window, cx);
            cx.stop_propagation();
        }))
        .on_action(cx.listener(|this, _: &ListSelectAll, window, cx| {
            if !this.table_focus.is_focused(window) {
                return;
            }
            this.inventory.select_visible();
            cx.notify();
            cx.stop_propagation();
        }))
        .on_action(cx.listener(|this, _: &OpenProgramMenu, window, cx| {
            if this.table_focus.is_focused(window) {
                this.open_focused_menu(window, cx);
                cx.stop_propagation();
            }
        }))
        .on_action(cx.listener(|this, _: &CopyProgramPath, window, cx| {
            if this.table_focus.is_focused(window) {
                this.copy_focused_path(window, cx);
                cx.stop_propagation();
            }
        }))
        .child(list)
}

fn phase_panel(inventory: &Inventory, palette: Palette) -> Div {
    let (title, detail, warning) = match inventory.phase {
        ScanPhase::Idle => ("Список ещё не проверялся", "Обновление читает записи Win32/MSI компьютера и текущего пользователя, сохраняет локальный каталог SQLite. Чужие профили не читаются. Установщики не запускаются; удаления нет.".to_owned(), false),
        ScanPhase::Running if inventory.metadata_checking=>("Проверяем связанные метаданные",format!("Основные источники просмотрены. {}",inventory.metadata_progress.map_or_else(||"Проверяем дополнительные источники.".to_owned(),|(processed,total)|format!("Обработано {processed} из {total} записей."))),false),
        ScanPhase::Running => ("Обнаруживаем программы", format!("Источник: {} · получено записей: {}. {}", inventory.current_source.as_ref().map_or("Подготовка", source_label), inventory.observed, if inventory.finished_at.is_some() { "Пока показан предыдущий каталог." } else { "Ожидаем результат." }), false),
        ScanPhase::Cancelling => ("Отмена обнаружения", "Ожидаем завершения текущего вызова Windows. Незавершённый результат не будет записан как новый каталог.".into(), true),
        ScanPhase::Saving => ("Сохраняем каталог", "Обнаружение закончено. Обновляем локальную базу; прежний список остаётся до подтверждения записи.".into(), false),
        ScanPhase::Cancelled => ("Обнаружение отменено", "Новый каталог не принят. Предыдущий результат сохранён, если он был.".into(), true),
        ScanPhase::Error => ("Не удалось обновить каталог", format!("{} {}", inventory.error.as_deref().unwrap_or("Часть источников недоступна."), if inventory.finished_at.is_some() { "Показан предыдущий каталог." } else { "Результата нет." }), true),
        ScanPhase::Ready => {
            let status = inventory.summary.as_ref().map(|summary| summary.status);
            let label = match status { Some(DiscoveryStatus::Complete) if inventory.omitted_records == 0 => "Win32/MSI проверены",
            Some(DiscoveryStatus::Complete) => "Каталог с пропусками", Some(DiscoveryStatus::Partial) => "Частичный каталог", Some(DiscoveryStatus::Truncated) => "Каталог ограничен", _ => "Каталог получен" };
            let mut detail = format!("{} приложений в полученной выборке. {}", inventory.catalog.len(), if inventory.persisted && inventory.conflicts != 0 { "Сохранена непротиворечивая часть; конфликтующие записи остаются в памяти." } else if inventory.persisted { "Локальная запись подтверждена." } else { "Результат только в памяти; сохранение не подтверждено." });
            if inventory.omitted_records > 0 { detail.push_str(&format!(" Без имени: {}; некорректных: {}; ограничено: {}.",inventory.omissions[0],inventory.omissions[1],inventory.omissions[2])); }
            if inventory.supplemental_unchecked>0{detail.push_str(&format!(" Связанные метаданные не подтверждены: {}.",inventory.supplemental_unchecked));}
            if inventory.ambiguous_matches > 0 { detail.push_str(&format!(" Неоднозначных совпадений: {}.", inventory.ambiguous_matches)); }
            if inventory.conflicts > 0 { detail.push_str(&format!(" Конфликтов идентичности: {}.", inventory.conflicts)); }
            if let Some(error) = &inventory.error { detail.push_str(&format!(" {error}")); }
            (label, detail, !matches!(status, Some(DiscoveryStatus::Complete)) || !inventory.persisted || inventory.conflicts > 0 || inventory.ambiguous_matches > 0 || inventory.omitted_records > 0)
        }
    };
    banner(
        title,
        detail,
        if warning {
            IconName::Warning
        } else {
            IconName::Info
        },
        if warning {
            ColorRole::Warning
        } else {
            ColorRole::Info
        },
        if warning {
            ColorRole::WarningSoft
        } else {
            ColorRole::InfoSoft
        },
        palette,
    )
}

fn coverage_panel(inventory: &Inventory, palette: Palette) -> Stateful<Div> {
    let rows = inventory
        .summary
        .as_ref()
        .map_or(inventory.coverage.as_slice(), |summary| {
            summary.sources.as_slice()
        });
    div()
        .id("inventory-source-coverage")
        .max_h(px(112.))
        .overflow_y_scroll()
        .flex()
        .flex_col()
        .gap(Spacing::S4.px())
        .child(
            TextStyle::Caption.apply(
                div()
                    .text_color(palette.color(ColorRole::TextSecondary))
                    .child(if inventory.phase != ScanPhase::Ready {
                        "Источники текущей/последней попытки (не предыдущего каталога)"
                    } else {
                        "Покрытие источников Windows (не весь список ПО)"
                    }),
            ),
        )
        .when(rows.is_empty(), |this| {
            this.child("Источники ещё не проверены.")
        })
        .children(rows.iter().map(|coverage| {
            TextStyle::Caption.apply(
                div()
                    .flex()
                    .justify_between()
                    .gap(Spacing::S8.px())
                    .child(source_label(&coverage.source))
                    .child(format!(
                        "{} · записей {} · пропущено {} · ошибок {}",
                        coverage_label(&coverage.status),
                        coverage.emitted,
                        coverage.skipped,
                        coverage.issue_count
                    )),
            )
        }))
        .children(inventory.supplemental_coverage.iter().map(|c| {
            TextStyle::Caption.apply(div().child(format!(
                "{} · {} · замечено {} · принято {} · ошибок {}",
                match c.source {
                    AssociationSource::AppPathsMachine => "App Paths · компьютер",
                    AssociationSource::AppPathsCurrentUser => "App Paths · пользователь",
                    AssociationSource::StartMenuCurrentUser => "Пуск · пользователь",
                    AssociationSource::StartMenuCommon => "Пуск · общий",
                    AssociationSource::DesktopCurrentUser => "Рабочий стол · пользователь",
                    AssociationSource::DesktopCommon => "Рабочий стол · общий",
                },
                match c.status {
                    SupplementalStatus::Complete => "Обход завершён",
                    SupplementalStatus::Partial => "Частично",
                    SupplementalStatus::Unavailable => "Недоступен",
                    SupplementalStatus::Cancelled => "Отменён",
                    SupplementalStatus::Truncated => "Ограничен",
                    SupplementalStatus::NotRun => "Не проверен",
                },
                c.observed,
                c.accepted,
                c.issue_count
            )))
        }))
}
fn source_label(source: &DiscoverySource) -> &'static str {
    match source {
        DiscoverySource::ArpMachine32 => "HKLM · 32-bit",
        DiscoverySource::ArpMachine64 => "HKLM · 64-bit",
        DiscoverySource::ArpCurrentUser => "HKCU",
        DiscoverySource::ArpLoadedCurrentUser => "HKEY_USERS · текущий пользователь",
        DiscoverySource::ArpExplicitLoadedUser => "HKEY_USERS · выбранный другой профиль",
        DiscoverySource::MsiMachine => "MSI · компьютер",
        DiscoverySource::MsiUserManaged => "MSI · управляемый пользователь",
        DiscoverySource::MsiUserUnmanaged => "MSI · пользователь",
    }
}
fn coverage_label(status: &SourceStatus) -> &'static str {
    match status {
        SourceStatus::Complete => "Готово",
        SourceStatus::Partial => "Частично",
        SourceStatus::Unavailable => "Недоступен",
        SourceStatus::Cancelled => "Отменён",
        SourceStatus::Truncated => "Ограничен",
        SourceStatus::AliasSatisfied => "Учтён другим источником",
        SourceStatus::NotRun => "Не проверен",
    }
}

fn row_data(row: &IndexedApplication, icon: ProgramIcon) -> ProgramRowData {
    let app = &row.application;
    ProgramRowData {
        key: ElementId::Uuid(app.id.as_uuid()),
        icon,
        name: visual_text(&app.name).into(),
        publisher: app.publisher.as_deref().map(visual_text).map(Into::into),
        version: app
            .version
            .as_deref()
            .map(visual_text)
            .unwrap_or_else(|| "—".into())
            .into(),
        kind: row_kind(row).into(),
        size: app
            .estimated_size
            .as_ref()
            .map_or_else(|| "—".into(), |size| size_label(size.bytes))
            .into(),
        date: app
            .installation_date
            .as_ref()
            .map_or_else(
                || "—".into(),
                |date| {
                    utc_label(date.timestamp.get())
                        .split_whitespace()
                        .next()
                        .unwrap_or("—")
                        .to_owned()
                },
            )
            .into(),
        scope: scope_label(&app.scope).into(),
        protection_note: row_protection(row).map(Into::into),
    }
}
fn detail_data(row: &IndexedApplication, icon: ProgramIcon) -> ProgramDetailsData {
    let app = &row.application;
    let field = |label: &'static str, value: String| ProgramDetailField {
        label: label.into(),
        value: value.into(),
    };
    let unknown = || "Неизвестно".to_owned();
    let mut fields = vec![
        field(
            "Версия",
            app.version
                .as_deref()
                .map(visual_text)
                .unwrap_or_else(unknown),
        ),
        field("Тип установки", row_kind(row).into()),
        field(
            "Источник",
            installation_source(app.installation_source).into(),
        ),
        field("Область", scope_label(&app.scope).into()),
        field(
            "Архитектура",
            if row.details.architecture_conflict {
                "Противоречащие сведения · неизвестно".into()
            } else {
                format!(
                    "{} · {}",
                    architecture_label(app.architecture),
                    row.details
                        .architecture_origin
                        .map_or("Источник не подтверждён", |o| o
                            .label())
                )
            },
        ),
        field(
            "WindowsInstaller · регистрация",
            row.details.windows_installer().label().into(),
        ),
        field(
            "SystemComponent",
            row.details.system_component().label().into(),
        ),
        field("NoRemove", row.details.no_remove().label().into()),
        field("Подпись", signature_label(app.signature).into()),
        field(
            "Защита",
            protection_note(app.protection)
                .unwrap_or("Отдельные признаки защиты не обнаружены")
                .into(),
        ),
        field(
            "Каталог установки",
            app.install_location
                .as_ref()
                .map_or_else(unknown, |path| visual_text(&path.display_lossy())),
        ),
        field(
            "Исполняемый файл",
            app.executable
                .as_ref()
                .map_or_else(unknown, |path| visual_text(&path.display_lossy())),
        ),
        field(
            "Размер · оценка",
            app.estimated_size.as_ref().map_or_else(unknown, |size| {
                format!(
                    "{} · {}",
                    size_label(size.bytes),
                    metadata_source(size.source)
                )
            }),
        ),
        field(
            "Дата по источнику",
            app.installation_date.as_ref().map_or_else(unknown, |date| {
                let day = date_label(date.timestamp.get());
                if date.source == MetadataSource::Msi {
                    format!("{day} · MSI (может отражать обслуживание)")
                } else {
                    format!("{day} · {}", metadata_source(date.source))
                }
            }),
        ),
        field(
            "Источники обнаружения",
            if row.sources.is_empty() {
                unknown()
            } else {
                row.sources
                    .iter()
                    .map(|source| source.label())
                    .collect::<Vec<_>>()
                    .join(", ")
            },
        ),
        field(
            "Идентичность",
            if row.stable_id {
                "Подтверждена локальным каталогом".into()
            } else {
                "Временная, не подтверждена сохранением".into()
            },
        ),
    ];
    if let Some(architecture) = row.details.msi_template_architecture {
        fields.push(field(
            "MSI · шаблон пакета",
            architecture_label(architecture).into(),
        ));
    }
    if let Some(exe) = &row.details.executable {
        fields.push(field("Связанный EXE · источник", exe.source.label().into()));
        fields.push(field(
            "PE архитектура",
            architecture_label(exe.architecture).into(),
        ));
        fields.push(field(
            "Встроенная подпись · наличие",
            exe.embedded_signature.label().into(),
        ));
        if let Some(v) = &exe.version {
            fields.push(field("PE-версия", visual_text(v)));
        }
    }
    for r in &row.details.registrations {
        for e in &r.fields {
            let hidden = matches!(
                e.field,
                RegistrationField::UninstallString
                    | RegistrationField::QuietUninstallString
                    | RegistrationField::ModifyPath
                    | RegistrationField::UrlInfoAbout
                    | RegistrationField::DisplayIcon
            );
            let value = match &e.state {
                RegistrationState::Unavailable => "Недоступно".into(),
                RegistrationState::Missing => "Нет значения".into(),
                RegistrationState::Invalid {
                    native_type,
                    byte_count,
                } => format!("Некорректное значение · тип {native_type} · {byte_count} байт"),
                RegistrationState::Text {
                    byte_count,
                    safe_text,
                } => {
                    if hidden {
                        format!("Наличие зафиксировано · {byte_count} байт · скрыто")
                    } else {
                        safe_text.as_ref().map_or_else(
                            || format!("Наличие зафиксировано · {byte_count} байт"),
                            |t| visual_text(&t.display_lossy()),
                        )
                    }
                }
                RegistrationState::Dword { value } => value.to_string(),
            };
            fields.push(ProgramDetailField {
                label: format!("{} · {}", r.source.label(), e.field.label()).into(),
                value: value.into(),
            });
        }
    }
    ProgramDetailsData { icon, name: visual_text(&app.name).into(), publisher: app.publisher.as_deref().map(visual_text).map(SharedString::from), fields, protection_note: protection_note(app.protection).map(Into::into), availability_note: "Сканирование остатков, запуск удаления и проверка связанных объектов пока не подключены.".into() }
}
/// Render untrusted registry/MSI metadata without hidden controls or bidi
/// overrides, preserving exact identities and stored strings unchanged.
pub(super) fn visual_text(value: &str) -> String {
    value.chars().map(|character| {
        if character.is_control() || matches!(character, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{206f}') {
            '\u{fffd}'
        } else { character }
    }).collect()
}

fn row_kind(row: &IndexedApplication) -> &'static str {
    if row.application.installation_type == InstallationType::Msi
        && !row.sources.iter().any(|source| {
            matches!(
                source,
                InventorySource::MsiMachine
                    | InventorySource::MsiUserManaged
                    | InventorySource::MsiUserUnmanaged
            )
        })
    {
        "MSI (признак ARP)"
    } else {
        kind_label(row.application.installation_type)
    }
}

fn date_label(timestamp: i64) -> String {
    utc_label(timestamp)
        .split_whitespace()
        .next()
        .unwrap_or("—")
        .to_owned()
}
fn row_protection(row: &IndexedApplication) -> Option<&'static str> {
    if row.details.system_component() == RegistrationFlag::Set {
        Some("Системный компонент")
    } else if row.details.no_remove() == RegistrationFlag::Set {
        Some("NoRemove: штатное удаление ограничено")
    } else if row.application.protection == Protection::Protected {
        Some("Защищённый объект")
    } else {
        None
    }
}
fn protection_note(protection: Protection) -> Option<&'static str> {
    match protection {
        Protection::Protected => Some("Защищённый объект"),
        Protection::Unknown => Some("Защита не проверена"),
        Protection::NotProtected => None,
    }
}
fn architecture_label(value: Architecture) -> &'static str {
    match value {
        Architecture::X86 => "x86",
        Architecture::X64 => "x64",
        Architecture::Arm => "ARM",
        Architecture::Arm64 => "ARM64",
        Architecture::Neutral => "Нейтральная",
        Architecture::Unknown => "Неизвестно",
    }
}
fn signature_label(value: SignatureStatus) -> &'static str {
    match value {
        SignatureStatus::Verified => "Проверена локально (кэш доверия)",
        SignatureStatus::Invalid => "Недействительна",
        SignatureStatus::Unsigned => "Без подписи",
        SignatureStatus::Unknown => "Не проверена",
    }
}
fn installation_source(value: InstallationSource) -> &'static str {
    match value {
        InstallationSource::Arp => "Реестр Uninstall",
        InstallationSource::WindowsInstaller => "Windows Installer",
        InstallationSource::PackageManager => "Менеджер пакетов",
        InstallationSource::MicrosoftStore => "Microsoft Store",
        InstallationSource::WinGet => "WinGet",
        InstallationSource::Scoop => "Scoop",
        InstallationSource::Chocolatey => "Chocolatey",
        InstallationSource::Shortcut => "Ярлык",
        InstallationSource::FileMetadata => "Метаданные файлов",
        InstallationSource::Unknown => "Неизвестно",
    }
}
fn metadata_source(value: MetadataSource) -> &'static str {
    match value {
        MetadataSource::Arp => "ARP",
        MetadataSource::Msi => "MSI",
        MetadataSource::Msix => "MSIX",
        MetadataSource::PeResource => "PE",
        MetadataSource::Filesystem => "Файловая система",
        MetadataSource::PackageManager => "Менеджер пакетов",
        MetadataSource::Unknown => "Неизвестный источник",
    }
}
fn size_label(bytes: u64) -> String {
    if bytes >= 1_073_741_824 {
        format!("≈ {:.1} ГиБ", bytes as f64 / 1_073_741_824.)
    } else if bytes >= 1_048_576 {
        format!("≈ {:.1} МиБ", bytes as f64 / 1_048_576.)
    } else {
        format!("≈ {:.1} КиБ", bytes as f64 / 1_024.)
    }
}

#[cfg(test)]
mod tests {
    use super::visual_text;

    #[test]
    fn metadata_visual_controls_are_visible() {
        assert_eq!(visual_text("Программа\u{202e}\n"), "Программа��");
    }
}
