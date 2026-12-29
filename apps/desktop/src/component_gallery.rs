//! Explicit, ignored native component gallery. All content is synthetic and
//! no catalog, settings, file, registry, icon extraction or clipboard I/O occurs.

use std::{cell::Cell, rc::Rc};

use gpui::{
    App, AppContext, Application, Context, Div, ElementId, Entity, FocusHandle, Font, KeyBinding,
    ScrollHandle, SharedString, TitlebarOptions, UniformListScrollHandle, Window, WindowBounds,
    WindowOptions, actions, div, prelude::*, px, size,
};

use rustyclear_ui::{
    assets::{BundledAssets, IconName, IconSize, icon, register_fonts},
    components::{
        ButtonSize, ButtonState, ButtonVariant, HistoryAuditData, HistoryDetailData,
        HistoryDetailState, HistoryFailureData, HistoryOutcomeData, HistoryRowData,
        HistorySelectionRow, HistoryState, HistoryStepData, HistoryTone, HistoryTransitionData,
        bind_history_keys, button_sized,
        helper_diagnostics::{
            HelperDiagnosticsData, HelperDiagnosticsState, HelperInstallationStatus,
            HelperLaunchStatus, HelperReleaseStatus, helper_diagnostics_panel,
        },
        history_detail_panel, history_panel, history_panel_selectable,
        loaded_scope::{
            LoadedProfileRow, LoadedRegistrationRow, LoadedScopeState, bind_loaded_scope_keys,
            loaded_registration_row, loaded_registrations_table, loaded_scope_banner,
            loaded_scope_panel,
        },
        navigation::{
            SidebarGroup, SidebarRowState, sidebar_group_header, sidebar_row, sidebar_toggle,
        },
        plan_review::{
            PlanReviewComparison, PlanReviewData, PlanReviewOutcome, PlanReviewReason,
            PlanReviewState, PlanReviewStep, PlanReviewTone, plan_review_panel,
        },
        programs::{
            ProgramColumn, ProgramColumns, ProgramDetailField, ProgramDetailsData, ProgramIcon,
            ProgramInspectorResizeEvent, ProgramMenuAction, ProgramMenuItem, ProgramResizeEvent,
            ProgramRowData, ProgramRowEvent, ProgramRowState, ProgramSort, bind_program_keys,
            clamp_inspector_width, program_context_menu, program_details, program_header,
            program_icon_from_bgra, program_row, programs_table,
        },
        search::{SearchInput, bind_search_keys},
    },
    theme::{
        ColorRole as C, Density, Palette, Radius, Spacing, TextStyle, ThemeMode, font_for_ui,
        geometry,
    },
};

actions!(rustyclear_gallery, [GalleryNext, GalleryPrevious]);

struct Gallery {
    light: Entity<ThemePane>,
    dark: Entity<ThemePane>,
    font: Font,
    golos_loaded: bool,
}

impl Render for Gallery {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let palette = Palette::for_appearance(ThemeMode::Light, gpui::WindowAppearance::Light);
        TextStyle::Body.apply(
            div()
                .size_full()
                .font(self.font.clone())
                .bg(palette.color(C::Window))
                .text_color(palette.color(C::Text))
                .flex()
                .flex_col()
                .gap(Spacing::S8.px())
                .p(Spacing::S12.px())
                .on_action(cx.listener(|_, _: &GalleryNext, window, cx| {
                    window.focus_next(); cx.stop_propagation();
                }))
                .on_action(cx.listener(|_, _: &GalleryPrevious, window, cx| {
                    window.focus_prev(); cx.stop_propagation();
                }))
                .child(TextStyle::PageTitle.apply(div().child("Галерея компонентов · только синтетические данные")))
                .child(TextStyle::Caption.apply(div().child(if self.golos_loaded {
                    "Golos Text зарегистрирован. Нет каталога Windows, операций, базы или доступа к буферу обмена."
                } else {
                    "Golos Text недоступен: Segoe UI. Нет каталога Windows, операций, базы или доступа к буферу обмена."
                })))
                .child(div().flex_1().min_h_0().flex().gap(Spacing::S12.px())
                    .child(self.light.clone()).child(self.dark.clone())),
        )
    }
}

struct ThemePane {
    palette: Palette,
    font: Font,
    search: Entity<SearchInput>,
    history_focus: FocusHandle,
    history_scroll: ScrollHandle,
    history_back_focus: FocusHandle,
    history_open: bool,
    choice_focus: FocusHandle,
    detail_focus: FocusHandle,
    group_expanded: bool,
    compact: bool,
    programs_selected: bool,
    density: Density,
    chosen_sid: bool,
    selected: Option<usize>,
    inspector_open: bool,
    last_event: SharedString,
    columns: ProgramColumns,
    sort: ProgramSort,
    scroll: UniformListScrollHandle,
    horizontal: ScrollHandle,
    foreign_scroll: UniformListScrollHandle,
    resize: Option<(ProgramColumn, f32, f32)>,
    inspector_width: f32,
    inspector_resize: Option<(f32, f32)>,
    sample_icon: ProgramIcon,
}

impl ThemePane {
    fn new(mode: ThemeMode, font: Font, cx: &mut Context<Self>) -> Self {
        let palette = Palette::for_appearance(mode, gpui::WindowAppearance::Light);
        let search = cx.new(|cx| {
            let mut input = SearchInput::new(palette, cx);
            input.set_clipboard_writes_enabled(false, cx);
            input
        });
        let sample_icon = program_icon_from_bgra(
            2,
            2,
            &[
                32, 180, 122, 255, 130, 100, 40, 255, 130, 100, 40, 255, 32, 180, 122, 255,
            ],
        )
        .map(ProgramIcon::Ready)
        .unwrap_or_default();
        Self {
            palette,
            font,
            search,
            history_focus: cx.focus_handle().tab_stop(true),
            history_scroll: ScrollHandle::new(),
            history_back_focus: cx.focus_handle().tab_stop(true),
            history_open: false,
            choice_focus: cx.focus_handle().tab_stop(true),
            detail_focus: cx.focus_handle().tab_stop(true),
            group_expanded: true,
            compact: false,
            programs_selected: false,
            density: Density::Standard,
            chosen_sid: false,
            selected: Some(0),
            inspector_open: true,
            last_event: "Действия образцов изменяют только состояние галереи.".into(),
            columns: ProgramColumns::default(),
            sort: ProgramSort::default(),
            scroll: UniformListScrollHandle::new(),
            horizontal: ScrollHandle::new(),
            foreign_scroll: UniformListScrollHandle::new(),
            resize: None,
            inspector_width: geometry::INSPECTOR_WIDTH,
            inspector_resize: None,
            sample_icon,
        }
    }

    fn header(label: &'static str) -> Div {
        TextStyle::SectionTitle.apply(div().child(label))
    }

    fn resize_column(&mut self, event: ProgramResizeEvent) {
        match event {
            ProgramResizeEvent::Begin { column, x } => {
                self.resize = Some((column, x, f32::from(self.columns.width_value(column))))
            }
            ProgramResizeEvent::Move { column, x } => {
                if let Some((active, origin, width)) = self.resize
                    && active == column
                {
                    self.columns.resize_to(column, width + x - origin);
                }
            }
            ProgramResizeEvent::Finish { column, .. } => {
                if self.resize.is_some_and(|(active, _, _)| active == column) {
                    self.resize = None;
                }
            }
            ProgramResizeEvent::Cancel { column } => {
                if let Some((active, _, width)) = self.resize
                    && active == column
                {
                    self.columns.resize_to(column, width);
                    self.resize = None;
                }
            }
            ProgramResizeEvent::Step { column, delta } => {
                self.columns.resize_to(
                    column,
                    f32::from(self.columns.width_value(column)) + f32::from(delta),
                );
            }
            ProgramResizeEvent::Reset { column } => {
                self.columns.resize_to(column, f32::from(column.minimum()));
            }
            ProgramResizeEvent::Maximize { column } => {
                self.columns.resize_to(column, ProgramColumns::MAX_WIDTH);
            }
        }
    }

    fn resize_inspector(&mut self, event: ProgramInspectorResizeEvent) {
        match event {
            ProgramInspectorResizeEvent::Begin { x } => {
                self.inspector_resize = Some((x, self.inspector_width))
            }
            ProgramInspectorResizeEvent::Move { x } => {
                if let Some((origin, width)) = self.inspector_resize {
                    self.inspector_width = clamp_inspector_width(width - (x - origin));
                }
            }
            ProgramInspectorResizeEvent::Finish { .. } => self.inspector_resize = None,
            ProgramInspectorResizeEvent::Cancel => {
                if let Some((_, width)) = self.inspector_resize.take() {
                    self.inspector_width = width;
                }
            }
            ProgramInspectorResizeEvent::Step { delta } => {
                self.inspector_width =
                    clamp_inspector_width(self.inspector_width + f32::from(delta))
            }
            ProgramInspectorResizeEvent::Reset => self.inspector_width = geometry::INSPECTOR_WIDTH,
            ProgramInspectorResizeEvent::Maximize => {
                self.inspector_width = geometry::INSPECTOR_MAX_WIDTH
            }
        }
    }

    fn buttons(&self, cx: &Context<Self>) -> Div {
        let palette = self.palette;
        div().flex().flex_wrap().gap(Spacing::S8.px()).children(
            [
                ("Primary", ButtonVariant::Primary),
                ("Secondary", ButtonVariant::Secondary),
                ("Ghost", ButtonVariant::Ghost),
                ("Danger", ButtonVariant::Danger),
            ]
            .into_iter()
            .enumerate()
            .flat_map(|(variant_index, (name, variant))| {
                [
                    ButtonState::Enabled,
                    ButtonState::Disabled,
                    ButtonState::Loading,
                ]
                .into_iter()
                .enumerate()
                .map(move |(state_index, state)| {
                    let label: SharedString = format!("{name} · {state:?}").into();
                    let button = button_sized(
                        ("gallery-button", variant_index * 3 + state_index),
                        label.clone(),
                        variant,
                        ButtonSize::Medium,
                        state,
                        palette,
                    );
                    if state.accepts_input() {
                        button.focusable().tab_stop(true).on_click(cx.listener(
                            move |this, _, _, cx| {
                                this.last_event = format!("Образец: {label}").into();
                                cx.notify();
                            },
                        ))
                    } else {
                        button
                    }
                })
            }),
        )
    }

    fn sidebar(&self, cx: &Context<Self>) -> Div {
        let palette = self.palette;
        let width = if self.compact {
            geometry::SIDEBAR_COMPACT_WIDTH
        } else {
            geometry::SIDEBAR_WIDTH
        };
        div()
            .w(px(width))
            .flex()
            .flex_col()
            .gap(Spacing::S4.px())
            .p(Spacing::S8.px())
            .bg(palette.color(C::Sidebar))
            .child(
                sidebar_toggle(self.compact, false, palette, self.font.clone())
                    .focusable()
                    .tab_stop(true)
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.compact = !this.compact;
                        cx.notify();
                    })),
            )
            .when(!self.compact, |nav| {
                nav.child(
                    sidebar_group_header(
                        SidebarGroup::Applications,
                        self.group_expanded,
                        true,
                        palette,
                        self.font.clone(),
                    )
                    .focusable()
                    .tab_stop(true)
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.group_expanded = !this.group_expanded;
                        cx.notify();
                    })),
                )
            })
            .when(
                self.compact || self.group_expanded || !self.programs_selected,
                |nav| {
                    nav.child(
                        sidebar_row(
                            "gallery-overview",
                            "Обзор",
                            IconName::Overview,
                            self.compact,
                            if self.programs_selected {
                                SidebarRowState::Available
                            } else {
                                SidebarRowState::Selected
                            },
                            palette,
                            self.font.clone(),
                        )
                        .focusable()
                        .tab_stop(true)
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.programs_selected = false;
                            cx.notify();
                        })),
                    )
                },
            )
            .when(
                self.compact || self.group_expanded || self.programs_selected,
                |nav| {
                    nav.child(
                        sidebar_row(
                            "gallery-programs",
                            "Все программы",
                            IconName::Package,
                            self.compact,
                            if self.programs_selected {
                                SidebarRowState::Selected
                            } else {
                                SidebarRowState::Available
                            },
                            palette,
                            self.font.clone(),
                        )
                        .focusable()
                        .tab_stop(true)
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.programs_selected = true;
                            cx.notify();
                        })),
                    )
                },
            )
            .when(!self.compact && self.group_expanded, |nav| {
                nav.child(sidebar_row(
                    "gallery-unavailable",
                    "Пакетные менеджеры",
                    IconName::PackageManagers,
                    false,
                    SidebarRowState::Unavailable,
                    palette,
                    self.font.clone(),
                ))
            })
    }

    fn catalog(&self, cx: &Context<Self>) -> Div {
        let palette = self.palette;
        let columns = self.columns;
        let sort_view = cx.weak_entity();
        let resize_view = cx.weak_entity();
        let row_view = cx.weak_entity();
        let selected = self.selected;
        let density = self.density;
        let mut order = [0usize, 1, 2];
        order.sort_by_key(|index| match self.sort.column {
            ProgramColumn::Kind | ProgramColumn::Scope => (index % 2, *index),
            _ => (*index, 0),
        });
        if self.sort.descending {
            order.reverse();
        }
        let sample_icon = self.sample_icon.clone();
        let header = program_header(
            &columns,
            self.sort,
            palette,
            move |column, _, app| {
                let _ = sort_view.update(app, |this, cx| {
                    let descending = this.sort.column == column && !this.sort.descending;
                    this.sort = ProgramSort { column, descending };
                    cx.notify();
                });
            },
            move |event, _, app| {
                let _ = resize_view.update(app, |this, cx| {
                    this.resize_column(event);
                    cx.notify();
                });
            },
        );
        div().h(px(200.)).flex().flex_col().child(programs_table(
            &columns,
            header,
            3,
            self.scroll.clone(),
            self.horizontal.clone(),
            move |range, _, _| {
                range
                    .map(|position| {
                        let index = order[position];
                        let row = ProgramRowData {
                            key: ElementId::Integer(index as u64),
                            icon: match index {
                                0 => sample_icon.clone(),
                                1 => ProgramIcon::Loading,
                                _ => ProgramIcon::Unavailable,
                            },
                            name: format!("Синтетический образец {index} · длинное название")
                                .into(),
                            publisher: Some("Издатель-образец".into()),
                            version: format!("1.{index}").into(),
                            kind: if index % 2 == 0 {
                                "MSI · x64"
                            } else {
                                "Win32 · x86"
                            }
                            .into(),
                            size: format!("Оценка {} MiB", 12 + index).into(),
                            date: format!("2026-01-0{}", index + 1).into(),
                            scope: if index % 2 == 0 {
                                "Компьютер"
                            } else {
                                "Пользователь"
                            }
                            .into(),
                            protection_note: (index == 2).then(|| "Не проверено".into()),
                        };
                        let view = row_view.clone();
                        program_row(
                            &row,
                            &columns,
                            ProgramRowState {
                                selected: selected == Some(index),
                                focused: false,
                                density,
                            },
                            palette,
                            move |event, _, app| {
                                let _ = view.update(app, |this, cx| {
                                    match event {
                                        ProgramRowEvent::Toggle => {
                                            this.selected = if this.selected == Some(index) {
                                                None
                                            } else {
                                                Some(index)
                                            }
                                        }
                                        ProgramRowEvent::Click { double_click, .. } => {
                                            this.selected = Some(index);
                                            if double_click {
                                                this.inspector_open = true;
                                            }
                                        }
                                        ProgramRowEvent::Details => {
                                            this.selected = Some(index);
                                            this.inspector_open = true;
                                        }
                                        ProgramRowEvent::ContextMenu { .. } => {
                                            this.last_event =
                                                "Образец контекстного меню ниже".into()
                                        }
                                    }
                                    cx.notify();
                                });
                            },
                        )
                    })
                    .collect()
            },
            palette,
        ))
    }

    fn inspector(&self, cx: &Context<Self>) -> Div {
        let palette = self.palette;
        if !self.inspector_open {
            return div().child(
                button_sized(
                    "gallery-inspector-open",
                    "Показать образец инспектора",
                    ButtonVariant::Secondary,
                    ButtonSize::Medium,
                    ButtonState::Enabled,
                    palette,
                )
                .focusable()
                .tab_stop(true)
                .on_click(cx.listener(|this, _, _, cx| {
                    this.inspector_open = true;
                    cx.notify();
                })),
            );
        }
        let info = ProgramDetailsData {
            name: "Синтетическое приложение".into(),
            icon: self.sample_icon.clone(),
            publisher: Some("Издатель-образец".into()),
            fields: vec![
                ProgramDetailField {
                    label: "Версия".into(),
                    value: "1.0".into(),
                },
                ProgramDetailField {
                    label: "Путь".into(),
                    value: "Синтетическое значение — файлов нет".into(),
                },
            ],
            protection_note: Some("Образец предупреждения".into()),
            availability_note: "Только образец UI, действий нет.".into(),
        };
        let close = cx.weak_entity();
        let resize = cx.weak_entity();
        div().h(px(330.)).flex().child(program_details(
            &info,
            palette,
            self.inspector_width,
            &self.detail_focus,
            move |_, app| {
                let _ = close.update(app, |this, cx| {
                    this.inspector_open = false;
                    cx.notify();
                });
            },
            move |event, _, app| {
                let _ = resize.update(app, |this, cx| {
                    this.resize_inspector(event);
                    cx.notify();
                });
            },
        ))
    }

    fn menu(&self, cx: &Context<Self>) -> Div {
        let items = [
            ProgramMenuItem {
                action: ProgramMenuAction::Details,
                label: "Открыть образец сведений".into(),
                enabled: true,
                disabled_reason: None,
                focus: None,
            },
            ProgramMenuItem {
                action: ProgramMenuAction::CopyPath,
                label: "Копировать путь".into(),
                enabled: false,
                disabled_reason: Some("Буфер обмена отключён в галерее.".into()),
                focus: None,
            },
            ProgramMenuItem {
                action: ProgramMenuAction::OpenFolder,
                label: "Открыть папку".into(),
                enabled: false,
                disabled_reason: Some("В галерее нет реальных папок.".into()),
                focus: None,
            },
        ];
        let view = cx.weak_entity();
        program_context_menu(&items, self.palette, move |action, _, app| {
            if action == ProgramMenuAction::Details {
                let _ = view.update(app, |this, cx| {
                    this.inspector_open = true;
                    cx.notify();
                });
            }
        })
    }

    fn scope(&self, cx: &Context<Self>) -> Div {
        let row = LoadedProfileRow {
            sid: "S-1-5-21-1-2-3-1000".into(),
            selected: self.chosen_sid,
            focus: self.choice_focus.clone(),
        };
        let view = cx.weak_entity();
        let palette = self.palette;
        div()
            .flex()
            .flex_col()
            .gap(Spacing::S8.px())
            .child(loaded_scope_panel(
                LoadedScopeState::Ready {
                    rows: &[row],
                    partial: true,
                },
                palette,
                move |index, _, app| {
                    if index == 0 {
                        let _ = view.update(app, |this, cx| {
                            this.chosen_sid = true;
                            cx.notify();
                        });
                    }
                },
            ))
            .child(loaded_scope_banner(
                self.chosen_sid.then_some("S-1-5-21-1-2-3-1000"),
                palette,
            ))
            .child(
                div()
                    .h(px(146.))
                    .flex()
                    .flex_col()
                    .child(loaded_registrations_table(
                        2,
                        self.foreign_scroll.clone(),
                        move |range, _, _| {
                            range
                                .map(|i| {
                                    loaded_registration_row(
                                        &LoadedRegistrationRow {
                                            key: ElementId::Integer(i as u64),
                                            name: format!("Образец записи {i}").into(),
                                            publisher: "Издатель-образец".into(),
                                            version: "1.0".into(),
                                            kind: "Win32".into(),
                                            estimated_size: "Неизвестно".into(),
                                            protection: "Не проверено".into(),
                                        },
                                        palette,
                                    )
                                })
                                .collect()
                        },
                        palette,
                    )),
            )
    }
    fn history_sample(&self, cx: &Context<Self>) -> Div {
        let palette = self.palette;
        if self.history_open {
            let detail = HistoryDetailData {
                application: "Синтетическое приложение".into(),
                application_provenance: "Тестовая запись имени на момент начала".into(),
                operation_id: "Синтетический ID операции".into(),
                plan_id: "Синтетический ID плана".into(),
                revision: "1".into(),
                mode: "Dry-run (образец)".into(),
                scope: "Тестовая область".into(),
                created: "2026-01-01 · тест".into(),
                updated: "2026-01-01 · тест".into(),
                status: "Частично завершено (образец)".into(),
                result: "Демонстрационные сведения о сохранённых событиях, не исполнение".into(),
                tone: HistoryTone::Warning,
                operation_failure: None,
                planned_steps: 2,
                recorded_steps: 2,
                audit_events: 2,
                legacy_phase_events: 1,
                unresolved_steps: 1,
                steps: vec![
                    HistoryStepData {
                        number: "1".into(),
                        action: "Review".into(),
                        attempt: "1".into(),
                        intent_at: "Тест · 10:00".into(),
                        requires_reconciliation: false,
                        outcome: Some(HistoryOutcomeData {
                            when: "Тест · 10:01".into(),
                            result: "Ошибка".into(),
                            change: "Без изменений".into(),
                            reason: None,
                            tone: HistoryTone::Danger,
                            failure: Some(HistoryFailureData {
                                kind: "Отказано в доступе".into(),
                                stage: "Проверка".into(),
                                code: Some("Win32 5 (образец)".into()),
                                copy: None,
                            }),
                        }),
                    },
                    HistoryStepData {
                        number: "2".into(),
                        action: "Verify".into(),
                        attempt: "1".into(),
                        intent_at: "Тест · 10:02".into(),
                        outcome: None,
                        requires_reconciliation: true,
                    },
                ],
                audit: vec![
                    HistoryAuditData {
                        sequence: "1".into(),
                        when: "Тест · 10:00".into(),
                        event: "Переход фазы".into(),
                        detail: "Синтетическая записанная фаза".into(),
                        transition: Some(HistoryTransitionData {
                            previous: "Ожидание".into(),
                            next: "Подготовка".into(),
                        }),
                        failure: None,
                        tone: HistoryTone::Info,
                    },
                    HistoryAuditData {
                        sequence: "2".into(),
                        when: "Тест · 10:01".into(),
                        event: "Старый переход фазы".into(),
                        detail: "Исходная и конечная фазы не сохранены (образец)".into(),
                        transition: None,
                        failure: None,
                        tone: HistoryTone::Warning,
                    },
                ],
                steps_has_more: false,
                audit_has_more: false,
            };
            return div()
                .flex()
                .flex_col()
                .gap(Spacing::S8.px())
                .child(
                    button_sized(
                        "gallery-history-back",
                        "Назад к образцу списка",
                        ButtonVariant::Secondary,
                        ButtonSize::Medium,
                        ButtonState::Enabled,
                        palette,
                    )
                    .track_focus(&self.history_back_focus)
                    .tab_stop(true)
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.history_open = false;
                        window.focus(&this.history_focus);
                        cx.notify();
                    })),
                )
                .child(history_detail_panel(
                    HistoryDetailState::Ready(&detail),
                    palette,
                    |_, _, _| {},
                ));
        }
        let rows = [HistorySelectionRow {
            data: HistoryRowData {
                when: "2026-01-01 · тест".into(),
                application: "Образец".into(),
                operation: "Синтетическая запись".into(),
                status: "Требуется сверка".into(),
                result: "Демонстрационные данные".into(),
                tone: HistoryTone::Warning,
                requires_reconciliation: true,
            },
            key: ElementId::Name("gallery-history-op".into()),
            focus: self.history_focus.clone(),
        }];
        let view = cx.weak_entity();
        div()
            .h(px(220.))
            .flex()
            .flex_col()
            .child(history_panel_selectable(
                &rows,
                HistoryState::Ready,
                palette,
                &self.history_scroll,
                move |index, window, app| {
                    if index == 0 {
                        let _ = view.update(app, |this, cx| {
                            this.history_open = true;
                            window.focus(&this.history_back_focus);
                            cx.notify();
                        });
                    }
                },
            ))
    }
}

impl Render for ThemePane {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let palette = self.palette;
        let report = PlanReviewData {
            application: "Образец отчёта".into(),
            scope: "Синтетический".into(),
            observed_at: "Тест".into(),
            evaluated_at: "Тест".into(),
            plan: None,
            comparison: PlanReviewComparison::NotAvailable,
            outcome: PlanReviewOutcome::Blocked,
            reasons: vec![PlanReviewReason {
                title: "Заблокировано".into(),
                detail: "В галерее не выполняются системные действия.".into(),
                tone: PlanReviewTone::Warning,
            }],
            steps: vec![PlanReviewStep {
                label: "Предпросмотр".into(),
                status: "Образец".into(),
                detail: "Не выполнялся.".into(),
            }],
            remaining_preconditions: vec!["Демонстрация предусловия".into()],
        };
        TextStyle::Body.apply(
            div()
                .id(if palette.is_dark() {
                    "gallery-dark"
                } else {
                    "gallery-light"
                })
                .flex_1()
                .min_w_0()
                .min_h_0()
                .overflow_y_scroll()
                .flex()
                .flex_col()
                .gap(Spacing::S16.px())
                .p(Spacing::S12.px())
                .font(self.font.clone())
                .bg(palette.color(C::Window))
                .text_color(palette.color(C::Text))
                .child(
                    TextStyle::PageTitle.apply(div().child(if palette.is_dark() {
                        "Тёмная тема"
                    } else {
                        "Светлая тема"
                    })),
                )
                .child(Self::header("Семантическая палитра"))
                .child(
                    div().flex().flex_wrap().gap(Spacing::S8.px()).children(
                        [
                            C::Window,
                            C::Sidebar,
                            C::Surface,
                            C::SurfaceSubtle,
                            C::SurfaceHover,
                            C::SurfacePressed,
                            C::Border,
                            C::BorderStrong,
                            C::Text,
                            C::TextSecondary,
                            C::TextMuted,
                            C::TextDisabled,
                            C::Accent,
                            C::AccentHover,
                            C::AccentPressed,
                            C::OnAccent,
                            C::AccentSoft,
                            C::AccentText,
                            C::Focus,
                            C::Success,
                            C::SuccessSoft,
                            C::Warning,
                            C::WarningSoft,
                            C::Danger,
                            C::DangerSoft,
                            C::DangerButton,
                            C::OnDanger,
                            C::Info,
                            C::InfoSoft,
                            C::Overlay,
                        ]
                        .into_iter()
                        .map(|role| {
                            div()
                                .flex()
                                .items_center()
                                .gap(Spacing::S4.px())
                                .child(
                                    div()
                                        .size(px(20.))
                                        .flex_none()
                                        .rounded(Radius::Small.px())
                                        .border_1()
                                        .border_color(palette.color(C::BorderStrong))
                                        .bg(palette.color(role)),
                                )
                                .child(TextStyle::Caption.apply(div().child(format!("{role:?}"))))
                        }),
                    ),
                )
                .child(Self::header("Типографика"))
                .children(
                    [
                        (TextStyle::DisplayMetric, "28 · 123"),
                        (TextStyle::PageTitle, "24 · Заголовок"),
                        (TextStyle::SectionTitle, "18 · Раздел"),
                        (TextStyle::PanelTitle, "16 · Панель"),
                        (TextStyle::Body, "14 · Основной текст"),
                        (TextStyle::BodyEmphasis, "14 · Medium"),
                        (TextStyle::Table, "13 · Таблица"),
                        (TextStyle::Button, "13 · Кнопка"),
                        (TextStyle::Caption, "12 · Кириллица"),
                        (TextStyle::Technical, "12 · Доп. данные"),
                    ]
                    .into_iter()
                    .map(|(style, label)| style.apply(div().whitespace_normal().child(label))),
                )
                .child(Self::header("Phosphor Regular · размеры 14/16/20/24/40"))
                .child(
                    div().flex().flex_wrap().gap(Spacing::S12.px()).children(
                        [
                            IconName::Overview,
                            IconName::Package,
                            IconName::Store,
                            IconName::Portable,
                            IconName::Leftovers,
                            IconName::Startup,
                            IconName::Services,
                            IconName::Tasks,
                            IconName::Drivers,
                            IconName::ContextMenu,
                            IconName::Disk,
                            IconName::PackageManagers,
                            IconName::Monitoring,
                            IconName::Snapshots,
                            IconName::Quarantine,
                            IconName::History,
                            IconName::Settings,
                            IconName::Search,
                            IconName::Filter,
                            IconName::Delete,
                            IconName::Restore,
                            IconName::Protected,
                            IconName::Warning,
                            IconName::Close,
                            IconName::ChevronDown,
                            IconName::Refresh,
                            IconName::Info,
                            IconName::Sidebar,
                        ]
                        .into_iter()
                        .map(|symbol| {
                            div()
                                .flex()
                                .flex_col()
                                .items_center()
                                .gap(Spacing::S4.px())
                                .child(icon(symbol, IconSize::Toolbar, palette.color(C::Text)))
                                .child(TextStyle::Caption.apply(div().child(format!("{symbol:?}"))))
                        }),
                    ),
                )
                .child(
                    div().flex().items_center().gap(Spacing::S8.px()).children(
                        [
                            IconSize::Inline,
                            IconSize::Small,
                            IconSize::Toolbar,
                            IconSize::Large,
                            IconSize::Empty,
                        ]
                        .into_iter()
                        .map(|size| icon(IconName::Package, size, palette.color(C::Text))),
                    ),
                )
                .child(Self::header("Кнопки и состояния"))
                .child(self.buttons(cx))
                .child(TextStyle::Caption.apply(div().child(self.last_event.clone())))
                .child(Self::header("Навигация"))
                .child(self.sidebar(cx))
                .child(Self::header("Нативный поиск"))
                .child(self.search.clone())
                .child(Self::header("Виртуальная таблица"))
                .child(
                    button_sized(
                        "gallery-density",
                        if self.density == Density::Standard {
                            "Плотность: стандартная"
                        } else {
                            "Плотность: компактная"
                        },
                        ButtonVariant::Secondary,
                        ButtonSize::Medium,
                        ButtonState::Enabled,
                        palette,
                    )
                    .focusable()
                    .tab_stop(true)
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.density = if this.density == Density::Standard {
                            Density::Compact
                        } else {
                            Density::Standard
                        };
                        cx.notify();
                    })),
                )
                .child(self.catalog(cx))
                .child(Self::header("Панель сведений"))
                .child(self.inspector(cx))
                .child(Self::header("Контекстное меню"))
                .child(self.menu(cx))
                .child(Self::header("История"))
                .child(self.history_sample(cx))
                .child(history_panel(&[], HistoryState::Loading, palette))
                .child(history_panel(&[], HistoryState::Ready, palette))
                .child(history_panel(
                    &[],
                    HistoryState::Error("Синтетическая ошибка"),
                    palette,
                ))
                .child(Self::header("Предварительная проверка"))
                .child(plan_review_panel(PlanReviewState::Ready(&report), palette))
                .child(Self::header(
                    "Диагностика помощника · синтетические состояния",
                ))
                .child(helper_diagnostics_panel(
                    HelperDiagnosticsState::Idle,
                    palette,
                ))
                .child(helper_diagnostics_panel(
                    HelperDiagnosticsState::Loading,
                    palette,
                ))
                .child(helper_diagnostics_panel(
                    HelperDiagnosticsState::Ready(&HelperDiagnosticsData {
                        installation: HelperInstallationStatus::PhysicalChecksPassed,
                        release: HelperReleaseStatus::SigningIdentityUnavailable,
                        launch: HelperLaunchStatus::LaunchQualificationUnavailable,
                    }),
                    palette,
                ))
                .child(helper_diagnostics_panel(
                    HelperDiagnosticsState::Ready(&HelperDiagnosticsData {
                        installation: HelperInstallationStatus::UnsafeAcl,
                        release: HelperReleaseStatus::NotChecked,
                        launch: HelperLaunchStatus::LaunchQualificationUnavailable,
                    }),
                    palette,
                ))
                .child(helper_diagnostics_panel(
                    HelperDiagnosticsState::Cancelled,
                    palette,
                ))
                .child(helper_diagnostics_panel(
                    HelperDiagnosticsState::Error,
                    palette,
                ))
                .child(Self::header("Загруженный профиль · синтетический SID"))
                .child(self.scope(cx)),
        )
    }
}

#[test]
#[ignore = "Explicit native component gallery; synthetic only, no clipboard or catalog"]
fn native_component_gallery() {
    let opened = Rc::new(Cell::new(false));
    let report = opened.clone();
    Application::new()
        .with_assets(BundledAssets)
        .run(move |cx: &mut App| {
            bind_search_keys(cx);
            bind_program_keys(cx);
            bind_loaded_scope_keys(cx);
            bind_history_keys(cx);
            cx.bind_keys([
                KeyBinding::new("tab", GalleryNext, None),
                KeyBinding::new("shift-tab", GalleryPrevious, None),
            ]);
            let golos_loaded = register_fonts(cx).is_ok();
            let font = font_for_ui(golos_loaded);
            let options = WindowOptions {
                window_bounds: Some(WindowBounds::centered(
                    size(px(geometry::WINDOW_WIDTH), px(geometry::WINDOW_HEIGHT)),
                    cx,
                )),
                window_min_size: Some(size(
                    px(geometry::MIN_WINDOW_WIDTH),
                    px(geometry::MIN_WINDOW_HEIGHT),
                )),
                titlebar: Some(TitlebarOptions {
                    title: Some("RustyClear · Галерея компонентов (тест)".into()),
                    appears_transparent: false,
                    ..Default::default()
                }),
                ..Default::default()
            };
            if cx
                .open_window(options, |_, cx| {
                    cx.new(|cx| {
                        let light = cx.new(|cx| ThemePane::new(ThemeMode::Light, font.clone(), cx));
                        let dark = cx.new(|cx| ThemePane::new(ThemeMode::Dark, font.clone(), cx));
                        Gallery {
                            light,
                            dark,
                            font,
                            golos_loaded,
                        }
                    })
                })
                .is_ok()
            {
                report.set(true);
                cx.on_window_closed(|cx| {
                    if cx.windows().is_empty() {
                        cx.quit();
                    }
                })
                .detach();
                cx.activate(true);
            } else {
                cx.quit();
            }
        });
    assert!(opened.get(), "Native gallery window did not open");
}
