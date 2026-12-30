//! Read-only selected-app evidence: explicit scope, actual coverage and typed
//! current candidates. The UI can inspect evidence, not select deletion targets.
mod backup_copy;
mod msi;
use super::{banner, history::utc_label, page_title, panel};
use crate::{
    app::{CloseDetails, Command, Desktop, ListNext, ListOpen, ListPrevious},
    evidence_scan::{EvidenceFilter, EvidencePhase, EvidenceSession, safe_display},
    views::control,
};
use gpui::{Div, ElementId, Window, div, prelude::*, px};
use rustyclear_domain::{
    ApplicationScope, DataCategory, EvidenceCoverage, EvidenceCoverageStatus, EvidenceFileOrigin,
    EvidenceFileOriginCoverage, EvidenceFileScope, EvidenceGraphRow, EvidenceKind,
    EvidenceMsiRegistryScope, EvidenceMsiScope, EvidenceMsiServiceScope, EvidenceObjectKind,
    EvidenceOrigin, EvidenceOriginCoverage, EvidenceOriginReason, EvidencePolarity,
    EvidenceRelationship, EvidenceScanMode, EvidenceShortcutSource, EvidenceSource,
    EvidenceSourceKind, EvidenceValueRead, ObjectLocation, Ownership, Protection, RegistryHive,
    RegistryLinkProof, RegistryValueName, RegistryView, RestoreCapability, ReviewSuggestion,
};
use rustyclear_ui::{
    assets::IconName,
    components::{
        ButtonState, ButtonVariant, button,
        evidence::{
            EvidenceCoverageRow, EvidenceCoverageStatus as UiCoverage, EvidenceDetailsData,
            EvidenceFact, EvidenceOriginReason as UiOriginReason, EvidenceOwnerEdge,
            EvidenceOwnership, EvidencePolarity as UiPolarity, EvidenceProtection,
            EvidenceRelationship as UiRelationship, EvidenceRowData, EvidenceScanState,
            evidence_coverage, evidence_details, evidence_row, evidence_scan_status,
            evidence_table,
        },
    },
    theme::{ColorRole, Palette, Spacing, TextStyle, geometry},
};

pub(super) fn evidence_screen(
    desktop: &Desktop,
    window: &Window,
    palette: Palette,
    cx: &Context<Desktop>,
) -> Div {
    if desktop.backup_copy.visible() {
        return backup_copy::screen(desktop, palette, cx);
    }
    let Some(session) = &desktop.evidence.active else {
        return div();
    };
    let generation = desktop.evidence.generation();
    let narrow = window.viewport_size().width < px(geometry::INSPECTOR_OVERLAY_THRESHOLD);
    let narrow_detail = narrow && session.inspected.is_some();
    let mut actions = div()
        .flex()
        .flex_wrap()
        .gap(Spacing::S8.px())
        .items_center()
        .child(control(
            button(
                "evidence-back",
                if session.manual_purpose.is_some() {
                    "К снимкам"
                } else {
                    "К предварительной проверке"
                },
                ButtonVariant::Secondary,
                ButtonState::Enabled,
                palette,
            ),
            &desktop.evidence_back_focus,
            Command::BackEvidence(generation),
            cx,
        ));
    if matches!(session.phase, EvidencePhase::Consent) {
        let enabled = !desktop.evidence.busy()
            && !desktop.rules.busy()
            && desktop.evidence_binding().is_some();
        let start = button(
            "evidence-start",
            "Начать чтение выбранной области",
            ButtonVariant::Primary,
            if enabled {
                ButtonState::Enabled
            } else {
                ButtonState::Disabled
            },
            palette,
        );
        actions = actions.child(if enabled {
            control(
                start,
                &desktop.evidence_start_focus,
                Command::StartEvidence((
                    generation,
                    session.scope.mode,
                    session.scope.file_scope,
                    session.scope.msi_scope,
                    session.scope.msi_registry_scope,
                    session.scope.msi_service_scope,
                )),
                cx,
            )
        } else {
            start
        });
    } else if matches!(
        session.phase,
        EvidencePhase::Preparing | EvidencePhase::Scanning
    ) {
        actions = actions.child(control(
            button(
                "evidence-cancel",
                "Отменить",
                ButtonVariant::Secondary,
                ButtonState::Enabled,
                palette,
            ),
            &desktop.evidence_cancel_focus,
            Command::CancelEvidence(generation),
            cx,
        ));
    } else if session.manual_purpose.is_none()
        && matches!(
            session.phase,
            EvidencePhase::Ready
                | EvidencePhase::Cancelled
                | EvidencePhase::Denied
                | EvidencePhase::Error
        )
        && !desktop.evidence.busy()
    {
        actions = actions.child(control(
            button(
                "evidence-reset",
                "Новая проверка",
                ButtonVariant::Secondary,
                ButtonState::Enabled,
                palette,
            ),
            &desktop.evidence_reset_focus,
            Command::ResetEvidence(generation),
            cx,
        ));
    }
    let mut screen = div()
        .key_context("RustyClearEvidence")
        .flex_1()
        .min_h_0()
        .min_w_0()
        .flex()
        .flex_col()
        .gap(Spacing::S8.px())
        .on_action(cx.listener(|this, _: &CloseDetails, window, cx| {
            let generation = this.evidence.generation();
            let command = if this.evidence.active.as_ref().is_some_and(|session|session.show_msi && session.msi_inspected.is_some()) {
                Command::CloseEvidenceMsiInspector(generation)
            } else if this.evidence.active.as_ref().is_some_and(|session|session.show_msi && session.show_msi_coverage) {
                Command::ToggleEvidenceMsiCoverage(generation)
            } else if this.evidence.active.as_ref().is_some_and(|session|session.show_msi) {
                Command::ToggleEvidenceMsi(generation)
            } else if this
                .evidence
                .active
                .as_ref()
                .is_some_and(|session| session.show_coverage)
            {
                Command::ToggleEvidenceCoverage(generation)
            } else if this
                .evidence
                .active
                .as_ref()
                .is_some_and(|session| session.inspected.is_some())
            {
                Command::CloseEvidenceInspector(generation)
            } else {
                Command::BackEvidence(generation)
            };
            this.dispatch(command, window, cx);
            cx.stop_propagation();
        }))
        .child(
            div()
                .flex()
                .flex_wrap()
                .items_start()
                .justify_between()
                .gap(Spacing::S8.px())
                .child(page_title(
                    "Связанные объекты",
                    "Только метаданные выбранного приложения; без очистки и удаления.",
                    palette,
                ))
                .child(actions),
        )
        .child(
            TextStyle::BodyEmphasis.apply(div().whitespace_normal().child(format!(
                "{} · {} · {} · {} · {} · {} · {}",
                safe_display(&session.binding.target.name),
                scope_label(&session.binding.target.scope),
                mode_label(session.scope.mode),
                file_scope_label(session.scope.file_scope),
                msi::scope_label(session.scope.msi_scope),
                msi::registry_scope_label(session.scope.msi_registry_scope),
                msi::service_scope_label(session.scope.msi_service_scope)
            ))),
        )
        .when(session.phase==EvidencePhase::Consent && session.scope.file_scope==EvidenceFileScope::ExpandedVerifiedFiles,|this|{
            let notice=if session.scope.shortcut_hints_limited {
                "Ярлыки отключены: полный допустимый набор не подтверждён. Ни один ярлык не читается.".to_owned()
            } else if session.scope.shortcut_hints.is_empty() {
                "Нет допустимых точных ярлыков. Ни один ярлык не читается.".to_owned()
            } else {
                format!("Согласие на {} точных ярлыков: все пути перечислены ниже. Ни один другой ярлык не читается.",session.scope.shortcut_hints.len())
            };
            this.child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(ColorRole::TextSecondary)).child(notice)))
        })
        .when(session.phase==EvidencePhase::Consent && session.scope.msi_scope==EvidenceMsiScope::SelectedProductComponents,|this|{
            let label=session.scope.msi_selected.as_ref().and_then(msi::selected_label).unwrap_or_else(||"Точная MSI-регистрация не подтверждена".to_owned());
            this.child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(ColorRole::TextSecondary)).child(format!("{label}. Ограниченный индекс ID и временные коды клиентов в этом контексте для фильтра, затем клиенты подтверждённых компонентов."))))
        })
        .when(session.phase==EvidencePhase::Consent && session.scope.msi_registry_scope==EvidenceMsiRegistryScope::SelectedSharedKeyContexts,|this|{
            this.child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(ColorRole::TextSecondary)).child("Дополнительно: только точные терминальные ключи по LOCAL-локаторам компонентов выбранного MSI; метаданные, без значений, обхода веток или действий.")))
        })
        .when(session.phase==EvidencePhase::Consent && session.scope.msi_service_scope==EvidenceMsiServiceScope::SelectedMachineServices,|this|{
            this.child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(ColorRole::TextSecondary)).child("Дополнительно: только точное машинное имя службы из терминального локатора подтверждённого компонента, при подтверждённом корне и ранее наблюдавшемся обычном .exe с одной жёсткой ссылкой. Запрос конфигурации и состояния без перечисления, запуска или изменения.")))
        });
    if session.show_msi && session.phase == EvidencePhase::Ready {
        return screen.child(msi::report_screen(
            desktop, session, generation, window, palette, cx,
        ));
    }
    if session.show_coverage && session.phase == EvidencePhase::Ready {
        return screen
            .child(control(
                button(
                    "evidence-coverage",
                    "К списку объектов",
                    ButtonVariant::Secondary,
                    ButtonState::Enabled,
                    palette,
                ),
                &desktop.evidence_coverage_focus,
                Command::ToggleEvidenceCoverage(generation),
                cx,
            ))
            .child(
                div()
                    .id("evidence-coverage-scroll")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(Spacing::S8.px())
                            .child(evidence_coverage(&coverage_rows(session), palette))
                            .child(super::local_rules::evaluation_panel(
                                &session.rule_evaluation,
                                session.result.as_ref(),
                                palette,
                            )),
                    ),
            );
    }
    if narrow_detail && let Some(row) = session.inspected_row() {
        return screen.child(inspector(desktop, session, row, generation, palette, cx));
    }
    let coverage = coverage_rows(session);
    let status = match session.phase {
        EvidencePhase::Consent => EvidenceScanState::Idle,
        EvidencePhase::Preparing => EvidenceScanState::Preparing,
        EvidencePhase::Scanning => EvidenceScanState::Scanning {
            observed: observed_count(session),
        },
        EvidencePhase::Saving => EvidenceScanState::Saving,
        EvidencePhase::Ready => EvidenceScanState::Ready {
            candidate_count: session
                .result
                .as_ref()
                .map_or(0, |result| result.rows.len()),
            partial: is_partial(session),
        },
        EvidencePhase::Cancelled if desktop.evidence.busy() => EvidenceScanState::Cancelling,
        EvidencePhase::Cancelled => EvidenceScanState::Cancelled,
        EvidencePhase::Denied => EvidenceScanState::Denied,
        EvidencePhase::Error => EvidenceScanState::Error,
        EvidencePhase::Invalidated => EvidenceScanState::Invalidated,
    };
    if session.phase != EvidencePhase::Ready {
        let body=div().flex().flex_col().gap(Spacing::S8.px())
            .child(evidence_scan_status(status,palette))
            .when(session.phase==EvidencePhase::Consent,|this|this.child(scope_summary(desktop,session,generation,palette,cx)))
            .when(!coverage.is_empty(),|this|this.child(evidence_coverage(&coverage,palette)))
            .when_some(session.msi_progress.as_ref(),|this,coverage|this.child(msi::coverage_panel(coverage,palette)))
            .when_some(session.msi_registry_progress.as_ref(),|this,coverage|this.child(msi::registry_coverage_panel(Some(coverage),palette)))
            .when_some(session.msi_service_progress.as_ref(),|this,coverage|this.child(msi::service_coverage_panel(Some(coverage),None,palette)))
            .when_some(session.message.as_ref(),|this,message|this.child(TextStyle::Caption.apply(div().text_color(palette.color(ColorRole::TextSecondary)).child(message.clone()))))
            .when(session.phase==EvidencePhase::Saving,|this|this.child(TextStyle::Caption.apply(div().child("Объекты не изменяются. Если выйти сейчас, переданная на сохранение запись метаданных в локальную базу может завершиться."))))
            .when(desktop.evidence.busy()&&matches!(session.phase,EvidencePhase::Consent|EvidencePhase::Invalidated),|this|this.child(TextStyle::Caption.apply(div().child("Предыдущий запрос ещё завершается. Его устаревшие сведения не будут показаны; начатая локальная транзакция не отзывается."))));
        return screen.child(
            div()
                .id("evidence-status-scroll")
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .child(body),
        );
    }
    let totals = &session.totals;
    let summary = format!(
        "Путей файлов в результате: {} · уникальных физических ID: {}. Логический объём известных файлов: {} (неизвестно: {}). На диске: {} (неизвестно: {}). Не оценка освобождения места.",
        totals.paths,
        totals.unique,
        format_bytes(totals.logical_known),
        totals.logical_unknown,
        format_bytes(totals.allocated_known),
        totals.allocated_unknown
    );
    screen = screen
        .child(evidence_scan_status(status, palette))
        .child(
            TextStyle::Caption.apply(
                div()
                    .whitespace_normal()
                    .text_color(palette.color(ColorRole::TextSecondary))
                    .child(summary),
            ),
        )
        .child(control(
            button(
                "evidence-coverage",
                "Покрытие источников",
                ButtonVariant::Secondary,
                ButtonState::Enabled,
                palette,
            ),
            &desktop.evidence_coverage_focus,
            Command::ToggleEvidenceCoverage(generation),
            cx,
        ))
        .when_some(
            session
                .result
                .as_ref()
                .and_then(|result| result.msi.as_ref()),
            |this, report| {
                this.child(control(
                    button(
                        "evidence-msi-show",
                        format!("Компоненты MSI: {}", report.components.len()),
                        ButtonVariant::Secondary,
                        ButtonState::Enabled,
                        palette,
                    ),
                    &desktop.evidence_msi_focus,
                    Command::ToggleEvidenceMsi(generation),
                    cx,
                ))
            },
        );
    let count = session
        .result
        .as_ref()
        .map_or(0, |result| result.rows.len());
    if count == 0 {
        return screen;
    }
    screen = screen.child(
        div()
            .flex()
            .flex_wrap()
            .items_center()
            .gap(Spacing::S4.px())
            .children(
                EvidenceFilter::ALL
                    .into_iter()
                    .zip(&desktop.evidence_filter_focus)
                    .enumerate()
                    .map(|(index, (filter, focus))| {
                        control(
                            button(
                                [
                                    "evidence-filter-all",
                                    "evidence-filter-files",
                                    "evidence-filter-registry",
                                ][index],
                                filter.label(),
                                ButtonVariant::Secondary,
                                ButtonState::Enabled,
                                palette,
                            ),
                            focus,
                            Command::FilterEvidence(generation, filter),
                            cx,
                        )
                    }),
            )
            .child(TextStyle::Caption.apply(div().child(format!(
                "Фильтр: {} · {} из {}",
                session.filter.label(),
                session.visible.len(),
                count
            )))),
    );
    if session.visible.is_empty() {
        return screen.child(banner(
            "Нет записей по фильтру",
            "Выберите другую категорию. Результат сканирования не изменён.",
            IconName::Info,
            ColorRole::Info,
            ColorRole::InfoSoft,
            palette,
        ));
    }
    let table = evidence_table(
        session.visible.len(),
        session.scroll.clone(),
        session.horizontal.clone(),
        cx.processor(move |this, range: std::ops::Range<usize>, window, cx| {
            let mut rows = Vec::with_capacity(range.len());
            if this.evidence.generation() != generation {
                return rows;
            }
            let Some(session) = &this.evidence.active else {
                return rows;
            };
            for index in range {
                let Some(row) = session.row(index) else {
                    continue;
                };
                let id = row.candidate.id;
                let data = row_data(session, row);
                let focused =
                    session.focused == Some(id) && this.evidence_list_focus.is_focused(window);
                let selected = session.inspected == Some(id);
                let view = cx.weak_entity();
                rows.push(evidence_row(
                    &data,
                    index,
                    focused,
                    selected,
                    palette,
                    move |clicked, window, cx| {
                        if let Some(view) = view.upgrade() {
                            view.update(cx, |this, cx| {
                                this.inspect_evidence(generation, clicked, id, window, cx)
                            });
                        }
                    },
                ));
            }
            rows
        }),
        palette,
    );
    let list = div()
        .id("evidence-list-focus")
        .flex_1()
        .min_h_0()
        .min_w_0()
        .flex()
        .flex_col()
        .border_1()
        .border_color(palette.color(ColorRole::Border))
        .focus(move |style| style.border_color(palette.color(ColorRole::Focus)))
        .track_focus(&desktop.evidence_list_focus)
        .tab_stop(true)
        .key_context("RustyClearEvidenceList")
        .on_action(cx.listener(|this, _: &ListNext, _, cx| {
            this.evidence_step(true, cx);
            cx.stop_propagation();
        }))
        .on_action(cx.listener(|this, _: &ListPrevious, _, cx| {
            this.evidence_step(false, cx);
            cx.stop_propagation();
        }))
        .on_action(cx.listener(|this, _: &ListOpen, window, cx| {
            this.inspect_focused_evidence(window, cx);
            cx.stop_propagation();
        }))
        .child(table);
    screen.child(
        div()
            .flex_1()
            .min_h_0()
            .min_w_0()
            .flex()
            .gap(Spacing::S8.px())
            .child(list)
            .when_some(session.inspected_row(), |this, row| {
                this.child(
                    div()
                        .w(px(geometry::INSPECTOR_WIDTH))
                        .flex_shrink_0()
                        .min_h_0()
                        .flex()
                        .flex_col()
                        .child(inspector(desktop, session, row, generation, palette, cx)),
                )
            }),
    )
}

fn mode_label(mode: EvidenceScanMode) -> &'static str {
    match mode {
        EvidenceScanMode::Quick => "Быстрая регистрация",
        EvidenceScanMode::ExpandedRegistry => "Связи реестра (ограниченно)",
    }
}
fn file_scope_label(scope: EvidenceFileScope) -> &'static str {
    match scope {
        EvidenceFileScope::InstallTreeOnly => "Стандартный каталог",
        EvidenceFileScope::ExpandedVerifiedFiles => "Дополнительные файлы (по точным якорям)",
    }
}
fn scope_summary(
    desktop: &Desktop,
    session: &EvidenceSession,
    generation: u64,
    palette: Palette,
    cx: &Context<Desktop>,
) -> Div {
    let mut content=panel(palette).child(TextStyle::SectionTitle.apply(div().child("Режим и область чтения")))
        .when_some(session.manual_purpose,|this,purpose|this.child(rustyclear_ui::components::manual_snapshot::manual_snapshot_capture_consent_panel(
            match purpose {
                rustyclear_storage::ManualSnapshotPurpose::Standalone=>rustyclear_ui::components::manual_snapshot::ManualSnapshotPurpose::Standalone,
                rustyclear_storage::ManualSnapshotPurpose::Begin=>rustyclear_ui::components::manual_snapshot::ManualSnapshotPurpose::Begin,
                rustyclear_storage::ManualSnapshotPurpose::Finish(_)=>rustyclear_ui::components::manual_snapshot::ManualSnapshotPurpose::Finish,
            },safe_display(&session.binding.target.name).into(),palette)))
        .child(div().flex().flex_wrap().gap(Spacing::S8.px()).children(
            [EvidenceScanMode::Quick,EvidenceScanMode::ExpandedRegistry].into_iter().zip(&desktop.evidence_mode_focus).enumerate().map(|(index,(mode,focus))| {
                let enabled=session.manual_purpose.is_none()&&!desktop.evidence.busy()&&desktop.evidence_binding().is_some();
                let button=button(["evidence-mode-quick","evidence-mode-registry"][index],mode_label(mode),
                    if session.scope.mode==mode{ButtonVariant::Primary}else{ButtonVariant::Secondary},
                    if enabled{ButtonState::Enabled}else{ButtonState::Disabled},palette);
                if enabled{control(button,focus,Command::SelectEvidenceMode(generation,mode),cx)}else{button}
            })
        ))
        .child(TextStyle::BodyEmphasis.apply(div().child(format!("Реестр: {}",mode_label(session.scope.mode)))))
        .child(div().flex().flex_wrap().gap(Spacing::S8.px()).children(
            [EvidenceFileScope::InstallTreeOnly,EvidenceFileScope::ExpandedVerifiedFiles].into_iter().zip(&desktop.evidence_file_scope_focus).enumerate().map(|(index,(scope,focus))| {
                let enabled=session.manual_purpose.is_none()&&!desktop.evidence.busy()&&desktop.evidence_binding().is_some();
                let button=button(["evidence-files-standard","evidence-files-verified"][index],file_scope_label(scope),
                    if session.scope.file_scope==scope{ButtonVariant::Primary}else{ButtonVariant::Secondary},
                    if enabled{ButtonState::Enabled}else{ButtonState::Disabled},palette);
                if enabled{control(button,focus,Command::SelectEvidenceFileScope(generation,scope),cx)}else{button}
            })
        ))
        .child(TextStyle::BodyEmphasis.apply(div().child(format!("Файлы: {}",file_scope_label(session.scope.file_scope)))))
        .child(div().flex().flex_wrap().gap(Spacing::S8.px()).children(
            [EvidenceMsiScope::NotRequested,EvidenceMsiScope::SelectedProductComponents].into_iter().zip(&desktop.evidence_msi_scope_focus).enumerate().map(|(index,(scope,focus))| {
                let enabled=session.manual_purpose.is_none()&&!desktop.evidence.busy()&&desktop.evidence_binding().is_some() && (scope==EvidenceMsiScope::NotRequested||session.scope.msi_eligible.is_some());
                let button=button(["evidence-msi-off","evidence-msi-on"][index],["Без MSI-компонентов","Компоненты точного MSI-продукта"][index],
                    if session.scope.msi_scope==scope{ButtonVariant::Primary}else{ButtonVariant::Secondary},
                    if enabled{ButtonState::Enabled}else{ButtonState::Disabled},palette);
                if enabled{control(button,focus,Command::SelectEvidenceMsiScope(generation,scope),cx)}else{button}
            })
        ))
        .child(TextStyle::BodyEmphasis.apply(div().child(msi::scope_label(session.scope.msi_scope))))
        .child(div().flex().flex_wrap().gap(Spacing::S8.px()).children(
            [EvidenceMsiRegistryScope::NotRequested,EvidenceMsiRegistryScope::SelectedSharedKeyContexts].into_iter().zip(&desktop.evidence_msi_registry_scope_focus).enumerate().map(|(index,(scope,focus))| {
                let enabled=session.manual_purpose.is_none()&&!desktop.evidence.busy()&&desktop.evidence_binding().is_some() && (scope==EvidenceMsiRegistryScope::NotRequested||(session.scope.msi_scope==EvidenceMsiScope::SelectedProductComponents && session.scope.msi_selected.is_some()));
                let button=button(["evidence-msi-registry-off","evidence-msi-registry-on"][index],["Без контекстов ключей MSI","Точные контексты ключей MSI"][index],
                    if session.scope.msi_registry_scope==scope{ButtonVariant::Primary}else{ButtonVariant::Secondary},
                    if enabled{ButtonState::Enabled}else{ButtonState::Disabled},palette);
                if enabled{control(button,focus,Command::SelectEvidenceMsiRegistryScope(generation,scope),cx)}else{button}
            })
        ))
        .child(TextStyle::BodyEmphasis.apply(div().child(msi::registry_scope_label(session.scope.msi_registry_scope))))
        .child(div().flex().flex_wrap().gap(Spacing::S8.px()).children(
            [EvidenceMsiServiceScope::NotRequested,EvidenceMsiServiceScope::SelectedMachineServices].into_iter().zip(&desktop.evidence_msi_service_scope_focus).enumerate().map(|(index,(scope,focus))| {
                let enabled=session.manual_purpose.is_none()&&!desktop.evidence.busy()&&desktop.evidence_binding().is_some() && (scope==EvidenceMsiServiceScope::NotRequested||(session.scope.msi_scope==EvidenceMsiScope::SelectedProductComponents && msi::service_eligible(session)));
                let button=button(["evidence-msi-service-off","evidence-msi-service-on"][index],["Без контекстов служб MSI","Точные машинные службы MSI"][index],
                    if session.scope.msi_service_scope==scope{ButtonVariant::Primary}else{ButtonVariant::Secondary},
                    if enabled{ButtonState::Enabled}else{ButtonState::Disabled},palette);
                if enabled{control(button,focus,Command::SelectEvidenceMsiServiceScope(generation,scope),cx)}else{button}
            })
        ))
        .child(TextStyle::BodyEmphasis.apply(div().child(msi::service_scope_label(session.scope.msi_service_scope))))
        .when(!msi::service_eligible(session),|this|this.child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(ColorRole::TextSecondary)).child("Для служб требуется отдельно выбрать компоненты точного текущего машинного MSI; пользовательская или ARP-регистрация не подходят. При отключении компонентов режим служб выключается."))))

        .when(session.scope.msi_scope==EvidenceMsiScope::NotRequested,|this|this.child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(ColorRole::TextSecondary)).child("Контексты ключей MSI доступны только после отдельного выбора компонентов точного текущего MSI-продукта. При отключении компонентов этот режим выключается."))))
        .child(TextStyle::Body.apply(div().whitespace_normal().child("Базовая проверка: метаданные точной регистрации выбранного приложения и заявленного каталога установки. Для подтверждения области при необходимости повторно читается только точное значение пути InstallLocation. Это не доказательство принадлежности. Содержимое EXE и обычных файлов не читается; для прочих значений реестра берутся только имя, тип и длина. Другие профили, произвольные корни и диски, сетевые/съёмные тома не обходятся.")))
        .child(TextStyle::Body.apply(div().whitespace_normal().child("После допустимой проверки её метаданные, в том числе частичные сведения, расположения, идентификаторы, размеры и признаки связи, сохраняются в локальной базе RustyClear. Не создаётся операция, изменение Windows, резервная копия или разрешение на очистку. Переданная на сохранение запись может завершиться после выхода.")));
    if session.scope.msi_eligible.is_none() {
        content=content.child(banner("MSI-компоненты недоступны","Требуется единственная актуальная первичная регистрация из завершённого нативного источника MSI. Флаг или GUID в записи ARP, чужой профиль и неподтверждённая регистрация не подходят.",IconName::Info,ColorRole::Info,ColorRole::InfoSoft,palette));
    }
    if session.scope.msi_scope == EvidenceMsiScope::SelectedProductComponents {
        if let Some(label) = session
            .scope
            .msi_selected
            .as_ref()
            .and_then(msi::selected_label)
        {
            content = content
                .child(TextStyle::BodyEmphasis.apply(div().whitespace_normal().child(label)));
        }
        content=content.child(TextStyle::Body.apply(div().whitespace_normal().child("Дополнительно Windows Installer перечислит до 20 000 идентификаторов компонентов только в точном контексте выбранного продукта. Для каждого ID временно читаются коды клиентских регистраций только в том же контексте, чтобы найти выбранный ProductCode; несвязанные идентификаторы и связи отбрасываются. Их пути, свойства, содержимое и клиенты в других контекстах не запрашиваются.")))
            .child(TextStyle::Body.apply(div().whitespace_normal().child("Только для компонентов с подтверждённым участием выбранного ProductCode проверяются коды зарегистрированных клиентов в трёх отдельных контекстах: машинном и двух текущего пользователя. Идентификаторы других клиентов не сохраняются и не показываются; известные текущие локальные записи (не более 4 096 в таблице сопоставления) связываются по точной идентичности, остальные учитываются общим числом. Связь регистрации не доказывает общую физическую собственность или эксклюзивность.")))
            .child(TextStyle::Body.apply(div().whitespace_normal().child("Для сопоставления с физическим файлом точный локатор ключевого объекта запрашивается только для выбранного продукта, когда в этой же проверке есть допустимые файловые наблюдения. Только совпавший существующий файловый объект может стать локальной связью в графе; несопоставленные пути не сохраняются. Дополнительная проверка регистровых локаторов требует отдельного режима MSI-ключей. Содержимое ключевых объектов или установочного пакета не читается. Нет all-user, чтения cache/MSI-базы, восстановления, установки, запуска или изменения Windows Installer.")))
            .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(ColorRole::TextSecondary)).child("Пределы этапа MSI: 80 000 попыток API индекса, клиентов и ключевого пути, 512 компонентов, 64 клиента на компонент. Обязательные ограниченные перепроверки уже выбранной регистрации и корня относятся к базовой проверке отдельно; других областей не добавляют. Дополнительный бюджет до 30 секунд только в пределах срока проверки. Отмена кооперативная между вызовами; это не гарантия длительности системного вызова.")));
    }
    if session.scope.msi_registry_scope == EvidenceMsiRegistryScope::SelectedSharedKeyContexts {
        content=content.child(TextStyle::Body.apply(div().whitespace_normal().child("В отдельном режиме контекстов ключей MSI для каждого уже подтверждённого компонента проверяется его точный LOCAL-локатор от Windows Installer для выбранного ProductCode в выбранном контексте. Это возможно и без файлового корня. Неподдерживаемые, неоднозначные и чужие локаторы отбрасываются; их исходный текст не показывается и не сохраняется.")))
            .child(TextStyle::BodyEmphasis.apply(div().child("Допустимы только точные терминальные ключи в документированной общей проекции (Shared):")))
            .child(TextStyle::Body.apply(div().whitespace_normal().child(match &session.binding.target.scope {
                ApplicationScope::User(_)=>"Только собственный уже загруженный HKCU Software — допустимый дочерний путь приложения (не общий корень, исключены чувствительные и защищённые имена). Принадлежность не установлена. Машинные и чужие пользовательские ключи не запрашиваются.",
                ApplicationScope::Machine=>r"Только выбранная машинная область: HKLM\Software\Microsoft\Windows\CurrentVersion\App Paths\<точное имя .exe> или HKLM\Software\Classes\TypeLib\{GUID}. Это защищённые контексты, не разрешение на действие. Пользовательские и прочие машинные ветки не запрашиваются.",
                _=>"Собственная или машинная область не подтверждена.",
            })))
            .child(TextStyle::Body.apply(div().whitespace_normal().child("Читаются только метаданные открытого стабильного ключа: точное допустимое имя, проекция, метка изменения, число дочерних ключей и значений. Ни дочерние ключи, ни значения (в том числе по умолчанию) не перечисляются и не читаются. Проверка цепи исключает переход через ссылки; доступны только тип/размер служебного маркера ссылки без его данных. Нет альтернативных проекций, перебора соседей, поиска обработчиков, COM, запуска, записи или удаления.")))
            .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(ColorRole::TextSecondary)).child("Предел дополнительной проверки: до 32 768 попыток метаданных в том же бюджете MSI/сроке выбранной проверки. Сохраняются только подтверждённые метаданные ключа и связь компонента с ним, не значения. Общая проекция не доказывает общую или исключительную принадлежность. Отдельная проверка App Paths из общего режима реестра имеет собственное согласие; этот режим MSI не читает значение по умолчанию.")));
    }
    if session.scope.msi_service_scope == EvidenceMsiServiceScope::SelectedMachineServices {
        content=content.child(TextStyle::BodyEmphasis.apply(div().whitespace_normal().child("Дополнительная проверка точных машинных служб:")))
            .child(TextStyle::Body.apply(div().whitespace_normal().child("Только уже подтверждённый компонент выбранного машинного ProductCode может дать точный терминальный локатор Services. Запрашивается исключительно точное имя такой службы через SCM (чтение), без открытия ветки Services, перечисления служб или подбора имени. До запроса нужен принятый физический корень выбранного приложения и уже наблюдавшийся в этой проверке допустимый обычный локальный .exe с одной жёсткой ссылкой. Сначала проверяется статус службы с отдельным процессом; общие процессы, драйверы, интерактивные и пользовательские экземпляры, а также известные защищённые имена исключаются. Неподтверждённый случай остаётся недоступным. Обычная MSI-запись ServiceInstall или путь EXE сами по себе не дают имени службы.")))
            .child(TextStyle::Body.apply(div().whitespace_normal().child("Временно читается ограниченная конфигурация службы, включая строку запуска с возможными аргументами, учётную запись, группу, зависимости и отображаемое имя; эти исходные данные не показываются и не сохраняются. Сравнивается только буквальный абсолютный путь .exe с ранее наблюдавшимся файлом и его физическим ID: полный путь в кавычках с возможным непрозрачным непустым суффиксом через пробел либо вся строка без кавычек, пробелов и аргументов. Другие формы не поддерживаются; аргументы не разбираются и не выполняются. Сохраняются подтверждённое имя службы, тип запуска, нормализованная категория учётной записи, число зависимостей, наличие аргументов, состояние на момент наблюдения и связь с существующим файловым объектом. Конфигурация относится к следующему запуску, состояние не устанавливает фактический исполняемый образ сейчас. Это защищённый контекст, не доказательство принадлежности. Службы не запускаются, не останавливаются, не изменяются.")))
            .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(ColorRole::TextSecondary)).child("Предел дополнительного этапа: до 64 допущенных отношений с точным локатором (включая повторяющиеся имена) и до 256 вызовов SCM, включая неудачные запросы, в пределах срока проверки. Планировщик заданий недоступен: точного проверенного якоря задачи нет. Ни одна задача не перечисляется и не запрашивается.")));
    }
    if session.scope.mode == EvidenceScanMode::ExpandedRegistry {
        content=content.child(TextStyle::Body.apply(div().whitespace_normal().child("Дополнительно: только точная запись App Paths по имени ранее физически наблюдавшегося EXE. Для подтверждения ссылки временно читается и буквально сравнивается только её значение по умолчанию REG_SZ; никаких команд не исполняется, переменные не раскрываются, исходные значения не показываются и не сохраняются.")))
            .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(ColorRole::TextSecondary)).child(match &session.binding.target.scope {
                ApplicationScope::Machine => "App Paths: только HKLM выбранной машинной записи, общая проекция WOW64. Соседние записи и другие области не читаются.",
                ApplicationScope::User(_) => "App Paths: только точный уже загруженный профиль текущего пользователя, общая проекция WOW64. Соседние записи и другие области не читаются.",
                _ => "App Paths: собственная или машинная область не подтверждена.",
            })))
            .child(TextStyle::Body.apply(div().whitespace_normal().child("Run, RunOnce, Software, RegisteredCapabilities, CLSID, TypeLib, ассоциации файлов, URL-протоколы и расширения оболочки не перебираются без точного подтверждённого якоря. Environment/PATH здесь не читается и не запрашивается. Отсутствие результата не означает отсутствие ссылок. Это не полное и не глубокое сканирование реестра.")));
        if let Some((path, _)) = &session.scope.executable_hint {
            content=content.child(TextStyle::BodyEmphasis.apply(div().child("Наблюдавшийся EXE для точной проверки App Paths (требуется повторная проверка физического ID):")))
                .child(TextStyle::Body.apply(div().whitespace_normal().child(safe_display(&path.display_lossy()))));
        } else {
            content=content.child(banner("App Paths: нет допустимого якоря",
                if session.scope.executable_unrenderable {"Полный путь EXE нельзя безопасно показать для согласия. App Paths не будет читаться."}
                else {"Нет точного наблюдавшегося EXE и допустимого корня. App Paths не будет читаться; остаётся ограниченная базовая проверка."},
                IconName::Info,ColorRole::Info,ColorRole::InfoSoft,palette));
        }
    }
    if session.scope.file_scope == EvidenceFileScope::ExpandedVerifiedFiles {
        content=content.child(TextStyle::Body.apply(div().whitespace_normal().child("Дополнительная файловая область разрешает только тот же точный InstallLocation, если он физически подтверждён строго внутри стандартной, неперенаправленной папки LocalLow текущего пользователя или ProgramData машинной записи. Сами LocalLow/ProgramData, соседние продукты, общие, системные и конкурирующие каталоги не обходятся; неподтверждённая область остаётся недоступной.")))
            .child(TextStyle::Body.apply(div().whitespace_normal().child("Ярлыки: только полный перечисленный ниже набор ранее наблюдавшихся F03 файлов .lnk из меню «Пуск» или рабочего стола выбранной области. Для доказательства прямой ссылки временно читаются только перечисленные файлы .lnk целиком (до 64 КиБ на чтение): проверяется их структура и сравнивается наблюдавшийся физический ID EXE. Сырые данные ярлыков и аргументы не сохраняются и не показываются; ярлыки и цели не запускаются, не разрешаются через оболочку. Соседние и другие профили не читаются.")));
        if session.scope.mode == EvidenceScanMode::Quick {
            if let Some((path, _)) = &session.scope.executable_hint {
                content = content
                    .child(TextStyle::BodyEmphasis.apply(div().child(
                        "Наблюдавшийся EXE только для проверки прямых ярлыков (не App Paths):",
                    )))
                    .child(
                        TextStyle::Body.apply(
                            div()
                                .whitespace_normal()
                                .child(safe_display(&path.display_lossy())),
                        ),
                    );
            } else {
                content=content.child(banner("Ярлыки: нет допустимого EXE-якоря","Путь/физический ID EXE или точный корень не подтверждены либо путь нельзя полностью показать. Ярлыки не читаются; проверяется только допустимый заявленный каталог и регистрация.",IconName::Info,ColorRole::Info,ColorRole::InfoSoft,palette));
            }
        }
        if session.scope.shortcut_hints_limited {
            content=content.child(banner("Ярлыки отключены","Полный набор наблюдавшихся ссылок нельзя безопасно показать или подтвердить в допустимом пределе. Никакая скрытая часть и никакой усечённый набор не читаются.",IconName::Warning,ColorRole::Warning,ColorRole::WarningSoft,palette));
        } else if session.scope.shortcut_hints.is_empty() {
            content=content.child(banner("Нет допустимых точных ярлыков","Связанные ярлыки не будут искать по имени или обходом папок; отсутствие подтверждённых ссылок не доказывает, что ярлыков нет.",IconName::Info,ColorRole::Info,ColorRole::InfoSoft,palette));
        } else {
            content = content.child(TextStyle::BodyEmphasis.apply(div().child(format!(
                "Полный набор путей для повторной проверки: {}",
                session.scope.shortcut_hints.len()
            ))));
            for hint in &session.scope.shortcut_hints {
                content=content.child(div().flex().flex_col().gap(Spacing::S4.px())
                    .child(TextStyle::BodyEmphasis.apply(div().whitespace_normal().child(safe_display(&hint.path.display_lossy()))))
                    .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(ColorRole::TextSecondary)).child(format!("{} · {} · физический ID зафиксирован · метка изменения: {}",shortcut_source_label(hint.source),format_bytes(u128::from(hint.logical_bytes)),filetime_label(hint.last_write))))));
            }
        }
    }
    if session.scope.competing_conflict {
        content=content.child(banner("Файловые источники отключены","Известен заявленный корень другой регистрации, чья идентичность не подтверждена сохранённым каталогом. Совместное использование исключить нельзя. Будет проверена только точная регистрация, если она доступна.",IconName::Warning,ColorRole::Warning,ColorRole::WarningSoft,palette));
    } else if session.scope.competing_overflow {
        content=content.child(banner("Файловые источники отключены","Не удалось учесть все известные конкурирующие корни в допустимых пределах. Будет проверена только точная регистрация, если она доступна.",IconName::Warning,ColorRole::Warning,ColorRole::WarningSoft,palette));
    } else if session.scope.declared_unrenderable {
        content=content.child(banner("Файловые источники отключены","Заявленный путь не удаётся полностью и безопасно отобразить для согласия. Скрытая часть пути не будет прочитана. Будет проверена только точная регистрация, если она доступна.",IconName::Warning,ColorRole::Warning,ColorRole::WarningSoft,palette));
    } else if let Some(path) = &session.scope.declared_path {
        content=content.child(TextStyle::BodyEmphasis.apply(div().child("Заявленный каталог установки (ещё не проверен):")))
            .child(TextStyle::Body.apply(div().whitespace_normal().child(safe_display(&path.display_lossy()))))
            .child(TextStyle::Caption.apply(div().text_color(palette.color(ColorRole::TextSecondary)).child(format!("Известных заявленных конкурирующих корней: {}. Их отсутствие не доказывает исключительную принадлежность.",session.scope.competing_count))));
    } else {
        content=content.child(banner("Нет заявленного каталога установки","Без точного заявленного каталога файлы и прямые ярлыки не читаются. Остаются точные доступные регистрационные сведения.",IconName::Info,ColorRole::Info,ColorRole::InfoSoft,palette));
    }
    content.child(TextStyle::Caption.apply(div().text_color(palette.color(ColorRole::TextSecondary)).child("Выбор режима сам по себе ничего не читает. Нажмите отдельную кнопку запуска, чтобы согласиться с показанной областью. До этого системные объекты не читаются.")))
}

fn inspector(
    desktop: &Desktop,
    session: &EvidenceSession,
    row: &EvidenceGraphRow,
    generation: u64,
    palette: Palette,
    cx: &Context<Desktop>,
) -> Div {
    let data = details_data(desktop, session, row);
    let backup_selection = desktop
        .backup_copy_selection()
        .map(|(selection, _)| selection)
        .filter(|selection| selection.candidate_id == row.candidate.id);
    div()
        .flex_1()
        .min_h_0()
        .min_w_0()
        .flex()
        .flex_col()
        .gap(Spacing::S4.px())
        .child(control(
            button(
                "evidence-close-details",
                "К списку объектов",
                ButtonVariant::Secondary,
                ButtonState::Enabled,
                palette,
            ),
            &desktop.evidence_details_focus,
            Command::CloseEvidenceInspector(generation),
            cx,
        ))
        .child({
            let eligible=!desktop.rules.busy()&&desktop.current_rule_target().is_some_and(|target|target.candidate_id==row.candidate.id);
            let button=button("evidence-local-rules","Локальные правила этого объекта",ButtonVariant::Secondary,if eligible{ButtonState::Enabled}else{ButtonState::Disabled},palette);
            if eligible{control(button,&desktop.evidence_rules_focus,Command::OpenRulesEvidence(generation,row.candidate.id),cx)}else{button}
        })
        .child({
            let eligible=backup_selection;
            let enabled=eligible.is_some()&&!desktop.backup_copy.busy();
            let button=button("evidence-backup-copy","Проверить резервное копирование файла",ButtonVariant::Secondary,if enabled{ButtonState::Enabled}else{ButtonState::Disabled},palette);
            if let Some(selection)=eligible.filter(|_|enabled){control(button,&desktop.backup_copy_open_focus,Command::OpenBackupCopy(selection),cx)}else{button}
        })
        .when(backup_selection.is_none(),|this|this.child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(ColorRole::TextSecondary)).child("Доступна только предварительная проверка одного точного обычного файла текущего пользователя из прежней быстрой выборки заявленного каталога, с одним жёстким именем и известным размером до 64 МиБ."))))
        .when(!desktop.current_rule_target().is_some_and(|target|target.candidate_id==row.candidate.id),|this|this.child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(ColorRole::TextSecondary)).child("Правило доступно только для точного текущего наблюдения с полностью отображаемым поддерживаемым селектором."))))
        .child(
            div()
                .id("evidence-inspector-scroll")
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .child(evidence_details(&data, palette)),
        )
}

fn observed_count(session: &EvidenceSession) -> Option<u32> {
    if !session.file_origin_coverage.is_empty() {
        Some(
            session
                .file_origin_coverage
                .iter()
                .map(|row| row.observed)
                .chain(
                    session
                        .origin_coverage
                        .iter()
                        .filter(|row| row.origin != EvidenceOrigin::InstallTree)
                        .map(|row| row.observed),
                )
                .fold(0u32, u32::saturating_add),
        )
    } else if !session.origin_coverage.is_empty() {
        Some(
            session
                .origin_coverage
                .iter()
                .map(|row| row.observed)
                .fold(0u32, u32::saturating_add),
        )
    } else {
        (!session.coverage.is_empty()).then(|| {
            session
                .coverage
                .iter()
                .map(|row| row.observed)
                .fold(0u32, u32::saturating_add)
        })
    }
}
fn is_partial(session: &EvidenceSession) -> bool {
    let registry_partial = session
        .scope
        .mode
        .origins()
        .iter()
        .filter(|origin| **origin != EvidenceOrigin::InstallTree)
        .any(|origin| {
            session
                .origin_coverage
                .iter()
                .find(|row| row.origin == *origin)
                .is_none_or(|row| {
                    let intentionally_excluded = row.origin == EvidenceOrigin::Environment
                        && row.status == EvidenceCoverageStatus::NotRun
                        && row.reason == EvidenceOriginReason::NotRequested;
                    !intentionally_excluded
                        && (row.status != EvidenceCoverageStatus::Complete
                            || row.skipped != 0
                            || row.issues != 0)
                })
        });
    let files_partial = session.scope.file_scope.origins().iter().any(|origin| {
        session
            .file_origin_coverage
            .iter()
            .find(|row| row.origin == *origin)
            .is_none_or(|row| {
                let intentionally_excluded = session.scope.file_scope
                    == EvidenceFileScope::ExpandedVerifiedFiles
                    && row.origin != EvidenceFileOrigin::DirectShortcut
                    && row.status == EvidenceCoverageStatus::NotRun
                    && row.reason == EvidenceOriginReason::NotRequested;
                !intentionally_excluded
                    && (row.status != EvidenceCoverageStatus::Complete
                        || row.skipped != 0
                        || row.issues != 0)
            })
    });
    let msi_partial = session.scope.msi_scope == EvidenceMsiScope::SelectedProductComponents
        && session
            .result
            .as_ref()
            .and_then(|result| result.msi.as_ref())
            .is_none_or(msi::report_partial);
    let msi_registry_partial = session.scope.msi_registry_scope
        == EvidenceMsiRegistryScope::SelectedSharedKeyContexts
        && session
            .result
            .as_ref()
            .and_then(|result| result.msi_registry.as_ref())
            .is_none_or(msi::registry_report_partial);
    let msi_service_partial = session.scope.msi_service_scope
        == EvidenceMsiServiceScope::SelectedMachineServices
        && session
            .result
            .as_ref()
            .and_then(|result| result.msi_services.as_ref())
            .is_none_or(msi::service_report_partial);
    registry_partial || files_partial || msi_partial || msi_registry_partial || msi_service_partial
}
fn coverage_rows(session: &EvidenceSession) -> Vec<EvidenceCoverageRow> {
    let mut rows = Vec::new();
    if !session.file_origin_coverage.is_empty() {
        rows.extend(
            session
                .scope
                .file_scope
                .origins()
                .iter()
                .filter_map(|origin| {
                    session
                        .file_origin_coverage
                        .iter()
                        .find(|row| row.origin == *origin)
                })
                .map(file_coverage_row),
        );
    }
    if session.origin_coverage.is_empty() {
        rows.extend(
            session
                .coverage
                .iter()
                .filter(|row| {
                    session.file_origin_coverage.is_empty()
                        || row.source != EvidenceSourceKind::InstallTree
                })
                .map(coverage_row),
        );
    } else {
        rows.extend(
            session
                .scope
                .mode
                .origins()
                .iter()
                .filter(|origin| {
                    session.file_origin_coverage.is_empty()
                        || **origin != EvidenceOrigin::InstallTree
                })
                .filter_map(|origin| {
                    session
                        .origin_coverage
                        .iter()
                        .find(|row| row.origin == *origin)
                })
                .map(origin_coverage_row),
        );
    }
    rows
}
fn ui_status(status: EvidenceCoverageStatus) -> UiCoverage {
    match status {
        EvidenceCoverageStatus::Complete => UiCoverage::Complete,
        EvidenceCoverageStatus::Partial => UiCoverage::Partial,
        EvidenceCoverageStatus::Unavailable => UiCoverage::Unavailable,
        EvidenceCoverageStatus::Cancelled => UiCoverage::Cancelled,
        EvidenceCoverageStatus::Truncated => UiCoverage::Truncated,
        EvidenceCoverageStatus::NotRun => UiCoverage::NotRun,
    }
}
pub(super) fn coverage_row(row: &EvidenceCoverage) -> EvidenceCoverageRow {
    EvidenceCoverageRow {
        source: source_label(row.source).into(),
        status: ui_status(row.status),
        observed: row.observed,
        emitted: row.emitted,
        skipped: row.skipped,
        issues: row.issues,
        reason: None,
        raw_value_reads: None,
        raw_bytes_read: None,
        link_reads: None,
        link_bytes_read: None,
    }
}
pub(super) fn origin_coverage_row(row: &EvidenceOriginCoverage) -> EvidenceCoverageRow {
    EvidenceCoverageRow {
        source: origin_label(row.origin).into(),
        status: ui_status(row.status),
        observed: row.observed,
        emitted: row.emitted,
        skipped: row.skipped,
        issues: row.issues,
        reason: Some(ui_reason(row.reason)),
        raw_value_reads: Some(row.raw_value_reads),
        raw_bytes_read: Some(row.raw_bytes_read),
        link_reads: None,
        link_bytes_read: None,
    }
}
fn ui_reason(reason: EvidenceOriginReason) -> UiOriginReason {
    match reason {
        EvidenceOriginReason::Completed => UiOriginReason::Completed,
        EvidenceOriginReason::NoMatchingReference => UiOriginReason::NoMatchingReference,
        EvidenceOriginReason::NoExactAnchor => UiOriginReason::NoExactAnchor,
        EvidenceOriginReason::ScopeUnavailable => UiOriginReason::ScopeUnavailable,
        EvidenceOriginReason::ReferenceMismatch => UiOriginReason::ReferenceMismatch,
        EvidenceOriginReason::AccessDenied => UiOriginReason::AccessDenied,
        EvidenceOriginReason::Changed => UiOriginReason::Changed,
        EvidenceOriginReason::Limit => UiOriginReason::Limit,
        EvidenceOriginReason::Unsupported => UiOriginReason::Unsupported,
        EvidenceOriginReason::Invalidated => UiOriginReason::Invalidated,
        EvidenceOriginReason::Cancelled => UiOriginReason::Cancelled,
        EvidenceOriginReason::NotRequested => UiOriginReason::NotRequested,
    }
}
pub(super) fn file_coverage_row(row: &EvidenceFileOriginCoverage) -> EvidenceCoverageRow {
    EvidenceCoverageRow {
        source: file_origin_label(row.origin).into(),
        status: ui_status(row.status),
        observed: row.observed,
        emitted: row.emitted,
        skipped: row.skipped,
        issues: row.issues,
        reason: Some(ui_reason(row.reason)),
        raw_value_reads: None,
        raw_bytes_read: None,
        link_reads: Some(row.link_reads),
        link_bytes_read: Some(row.link_bytes_read),
    }
}
pub(super) fn file_origin_label(origin: EvidenceFileOrigin) -> &'static str {
    match origin {
        EvidenceFileOrigin::StandardInstallRoot => "Файлы · стандартный заявленный каталог",
        EvidenceFileOrigin::SelectedLocalLowRoot => "Файлы · точный LocalLow",
        EvidenceFileOrigin::SelectedProgramDataRoot => "Файлы · точный ProgramData",
        EvidenceFileOrigin::DirectShortcut => "Ярлыки · точные прямые ссылки",
    }
}
fn shortcut_source_label(source: EvidenceShortcutSource) -> &'static str {
    match source {
        EvidenceShortcutSource::StartMenuCurrentUser => "Меню Пуск текущего пользователя",
        EvidenceShortcutSource::StartMenuCommon => "Общее меню Пуск",
        EvidenceShortcutSource::DesktopCurrentUser => "Рабочий стол текущего пользователя",
        EvidenceShortcutSource::DesktopCommon => "Общий рабочий стол",
    }
}
fn filetime_label(value: u64) -> String {
    value
        .checked_sub(116_444_736_000_000_000)
        .and_then(|ticks| i64::try_from(ticks / 10_000).ok())
        .filter(|millis| *millis <= 253_402_300_799_999)
        .map_or_else(
            || "не отображается как дата; сохранена исходная метка".to_owned(),
            |millis| format!("{} UTC", utc_label(millis)),
        )
}
fn source_label(source: EvidenceSourceKind) -> &'static str {
    match source {
        EvidenceSourceKind::InstallTree => "Заявленный каталог установки",
        EvidenceSourceKind::Registration => "Точная регистрация приложения",
    }
}
pub(super) fn origin_label(origin: EvidenceOrigin) -> &'static str {
    match origin {
        EvidenceOrigin::InstallTree => "Заявленный каталог установки",
        EvidenceOrigin::ExactRegistration => "Точная регистрация приложения",
        EvidenceOrigin::AppPaths => "App Paths",
        EvidenceOrigin::Run => "Run",
        EvidenceOrigin::RunOnce => "RunOnce",
        EvidenceOrigin::RegisteredCapabilities => "RegisteredCapabilities",
        EvidenceOrigin::SoftwareReference => "Software · точные ссылки",
        EvidenceOrigin::ClassClsid => "Classes / CLSID",
        EvidenceOrigin::TypeLib => "TypeLib",
        EvidenceOrigin::FileAssociation => "Ассоциации файлов",
        EvidenceOrigin::UrlProtocol => "URL-протоколы",
        EvidenceOrigin::ShellExtension => "Расширения оболочки",
        EvidenceOrigin::Environment => "Environment / PATH",
    }
}
fn graph_source_label(row: &EvidenceGraphRow) -> String {
    if let Some(origin) = row.file_origin {
        let label = file_origin_label(origin);
        return if let Some(proof) = &row.shortcut_proof {
            format!(
                "{label} · {} · метка изменения {}",
                shortcut_source_label(proof.source),
                filetime_label(proof.last_write)
            )
        } else {
            label.to_owned()
        };
    }
    let label = if row.origins.is_empty() {
        source_label(row.source).to_owned()
    } else {
        row.origins
            .iter()
            .map(|origin| origin_label(*origin))
            .collect::<Vec<_>>()
            .join(" · ")
    };
    match row.value_read {
        Some(EvidenceValueRead::MetadataOnly) => format!("{label}; имя, тип и длина без данных"),
        Some(EvidenceValueRead::RawBytesValidated) => {
            format!("{label}; точное значение проверено временно, без сохранения данных")
        }
        None => label,
    }
}
fn scope_label(scope: &ApplicationScope) -> &'static str {
    match scope {
        ApplicationScope::Machine => "Компьютер",
        ApplicationScope::User(_) => "Выбранная область пользователя (SID скрыт)",
        ApplicationScope::Provisioned => "Будущие профили",
        ApplicationScope::Unknown => "Область неизвестна",
    }
}
fn category_label(category: DataCategory) -> &'static str {
    match category {
        DataCategory::ProgramFile => "Файл программы",
        DataCategory::Cache => "Кэш",
        DataCategory::Log => "Журнал",
        DataCategory::Configuration => "Настройки",
        DataCategory::UserDocument => "Пользовательские документы",
        DataCategory::UserProfile => "Профиль пользователя",
        DataCategory::System => "Системные данные",
        DataCategory::Unknown => "Не установлена",
    }
}
fn format_bytes(bytes: u128) -> String {
    let (unit, name) = if bytes >= 1_073_741_824 {
        (1_073_741_824, "ГиБ")
    } else if bytes >= 1_048_576 {
        (1_048_576, "МиБ")
    } else if bytes >= 1024 {
        (1024, "КиБ")
    } else {
        return format!("{bytes} байт");
    };
    format!("≈ {}.{} {name}", bytes / unit, (bytes % unit) * 10 / unit)
}
fn size_value(value: Option<u64>) -> String {
    value.map_or_else(
        || "Неизвестно".into(),
        |bytes| format_bytes(u128::from(bytes)),
    )
}
fn registry_view(view: RegistryView) -> &'static str {
    match view {
        RegistryView::View32 => "32-bit",
        RegistryView::View64 => "64-bit",
        RegistryView::Shared => "общая проекция",
    }
}
fn registry_root(hive: &RegistryHive) -> &'static str {
    match hive {
        RegistryHive::Machine => "HKLM",
        RegistryHive::User(_) => "HKU · текущий пользователь",
    }
}
fn registry_type(kind: u32) -> String {
    match kind {
        0 => "REG_NONE".into(),
        1 => "REG_SZ".into(),
        2 => "REG_EXPAND_SZ".into(),
        3 => "REG_BINARY".into(),
        4 => "REG_DWORD".into(),
        7 => "REG_MULTI_SZ".into(),
        11 => "REG_QWORD".into(),
        _ => format!("Тип {kind}"),
    }
}
fn row_data(session: &EvidenceSession, row: &EvidenceGraphRow) -> EvidenceRowData {
    let object = &row.candidate.object;
    let (title, location) = match &object.location {
        ObjectLocation::File { path, .. } => {
            let path = path.display_lossy();
            let name = path.rsplit('\\').next().unwrap_or(&path);
            (
                format!(
                    "{}: {}",
                    if row.kind == EvidenceObjectKind::Directory {
                        "Каталог (контекст)"
                    } else if row.file_origin == Some(EvidenceFileOrigin::DirectShortcut) {
                        "Ярлык (.lnk)"
                    } else {
                        "Файл"
                    },
                    safe_display(name)
                ),
                safe_display(&path),
            )
        }
        ObjectLocation::RegistryKey { hive, view, key } => (
            "Ключ реестра".to_owned(),
            format!(
                "{} [{}]\\{}",
                registry_root(hive),
                registry_view(*view),
                safe_display(&key.display_lossy())
            ),
        ),
        ObjectLocation::RegistryValue {
            hive,
            view,
            key,
            value,
            value_type,
        } => {
            let name = match value {
                RegistryValueName::Default => "Безымянное (по умолчанию)".to_owned(),
                RegistryValueName::Named(name) => {
                    format!("Именованное: {}", safe_display(&name.display_lossy()))
                }
            };
            (
                format!("Значение: {name} · {}", registry_type(*value_type)),
                format!(
                    "{} [{}]\\{}",
                    registry_root(hive),
                    registry_view(*view),
                    safe_display(&key.display_lossy())
                ),
            )
        }
        ObjectLocation::Native { .. } => (
            "Нативный объект".to_owned(),
            "Не поддерживается в этой области".to_owned(),
        ),
    };
    let (logical_size, allocated_size) = match row.kind {
        EvidenceObjectKind::File => (
            size_value(object.snapshot.logical_bytes),
            size_value(object.snapshot.allocated_bytes),
        ),
        EvidenceObjectKind::Directory => {
            ("Не итог каталога".to_owned(), "Не итог каталога".to_owned())
        }
        EvidenceObjectKind::RegistryValue => (
            size_value(object.snapshot.logical_bytes),
            "Не применимо".to_owned(),
        ),
        EvidenceObjectKind::RegistryKey => ("Не применимо".to_owned(), "Не применимо".to_owned()),
    };
    EvidenceRowData {
        key: ElementId::Uuid(row.candidate.id.as_uuid()),
        title: title.into(),
        location: location.into(),
        category: category_label(row.candidate.category).into(),
        ownership: match row.candidate.ownership {
            Ownership::ExclusiveVerified => EvidenceOwnership::ExclusiveVerified,
            Ownership::Shared => EvidenceOwnership::Shared,
            Ownership::Unknown => EvidenceOwnership::Unknown,
        },
        protection: match row.candidate.protection {
            Protection::Protected => EvidenceProtection::Protected,
            Protection::NotProtected => EvidenceProtection::NotProtected,
            Protection::Unknown => EvidenceProtection::Unknown,
        },
        confidence: row.candidate.confidence.get(),
        logical_size: logical_size.into(),
        allocated_size: allocated_size.into(),
        status: rule_status(
            session,
            row,
            match row.candidate.review_suggestion() {
                ReviewSuggestion::DoNotSelect => "Не выбирать · только сведения",
                ReviewSuggestion::ManualReview | ReviewSuggestion::StrongEvidence => {
                    "Только сведения"
                }
            },
        ),
    }
}
fn rule_status(
    session: &EvidenceSession,
    row: &EvidenceGraphRow,
    base: &str,
) -> gpui::SharedString {
    let mut status = base.to_owned();
    if let crate::local_rules::RuleEvaluationState::Ready(report, provenance) =
        &session.rule_evaluation
        && session
            .result
            .as_ref()
            .is_some_and(|result| result.id == report.scan_id)
    {
        let matched = |effect| {
            report.evaluations.iter().any(|entry| {
                entry.status == rustyclear_domain::RuleEvaluationStatus::Matched
                    && entry.object_id == Some(row.candidate.object.id)
                    && entry.effect == effect
            })
        };
        if matched(rustyclear_domain::RuleEffect::Exclude) {
            status.push_str(&format!(" · исключение ({})", provenance.badge()));
        }
        if matched(rustyclear_domain::RuleEffect::RequireReview) {
            status.push_str(&format!(" · ручная проверка ({})", provenance.badge()));
        }
    }
    status.into()
}
fn evidence_source(source: EvidenceSource) -> &'static str {
    match source {
        EvidenceSource::Registry => "Реестр",
        EvidenceSource::Msi => "MSI",
        EvidenceSource::Msix => "MSIX",
        EvidenceSource::Filesystem => "Файловая система",
        EvidenceSource::PackageManager => "Менеджер пакетов",
        EvidenceSource::ServiceManager => "Службы",
        EvidenceSource::TaskScheduler => "Планировщик",
        EvidenceSource::Signature => "Подпись",
        EvidenceSource::Snapshot => "Снимок",
        EvidenceSource::Rule => "Правило",
    }
}
fn evidence_kind(kind: EvidenceKind) -> &'static str {
    match kind {
        EvidenceKind::ExactIdentity => "Точная идентичность",
        EvidenceKind::DeclaredOwnership => "Заявленная принадлежность",
        EvidenceKind::VerifiedExclusiveOwnership => "Проверенная исключительность",
        EvidenceKind::InstallationLocation => "Каталог установки",
        EvidenceKind::NameMatch => "Совпадение имени",
        EvidenceKind::PublisherMatch => "Совпадение издателя",
        EvidenceKind::Dependency => "Зависимость",
        EvidenceKind::SharedResource => "Общий ресурс",
        EvidenceKind::ProtectedResource => "Защищённый ресурс",
        EvidenceKind::UserData => "Пользовательские данные",
        EvidenceKind::UnknownOwnership => "Принадлежность неизвестна",
    }
}
fn details_data(
    desktop: &Desktop,
    session: &EvidenceSession,
    row: &EvidenceGraphRow,
) -> EvidenceDetailsData {
    let object = &row.candidate.object;
    EvidenceDetailsData {
        row: row_data(session,row),
        application: safe_display(&session.binding.target.name).into(),
        scope: scope_label(&session.binding.target.scope).into(),
        identity: match &object.location {
            ObjectLocation::File {
                identity: Some(_), ..
            } if row.shortcut_proof.is_some() => "Физический ID ярлыка и точная литеральная ссылка на наблюдавшийся EXE подтверждены; ярлык не запускался; принадлежность не установлена",
            ObjectLocation::File {
                identity: Some(_), ..
            } => "Физический идентификатор получен",
            ObjectLocation::File { identity: None, .. } => "Не подтверждена",
            ObjectLocation::RegistryKey { .. } | ObjectLocation::RegistryValue { .. } => {
                match row.registry_proof {
                    Some(RegistryLinkProof::SelectedRegistration) => {
                        "Точная регистрационная идентичность"
                    }
                    Some(RegistryLinkProof::ExactExecutableReference) => {
                        "Точная ссылка на наблюдавшийся EXE; принадлежность не установлена"
                    }
                    None => "Точная принадлежность не подтверждена",
                }
            }
            ObjectLocation::Native { .. } => "Не подтверждена",
        }
        .into(),
        source: graph_source_label(row).into(),
        observed_at: format!("{} UTC", utc_label(object.snapshot.observed_at.get())).into(),
        link_count: row.link_count,
        restore: match row.candidate.restore {
            RestoreCapability::BackupPossible => "Возможность резервирования (не копия)",
            RestoreCapability::NotRestorable => "Не восстанавливается",
            RestoreCapability::Unknown => "Не проверено; резервная копия не создавалась",
        }
        .into(),
        owners: row
            .owners
            .iter()
            .map(|edge| {
                let owner = if edge.application_id == session.binding.target.application_id {
                    safe_display(&session.binding.target.name)
                } else {
                    desktop
                        .inventory
                        .catalog
                        .iter()
                        .find(|app| app.application.id == edge.application_id)
                        .map_or_else(
                            || format!("ID приложения: {}", edge.application_id),
                            |app| safe_display(&app.application.name),
                        )
                };
                EvidenceOwnerEdge {
                    owner: owner.into(),
                    relationship: match edge.relationship {
                        EvidenceRelationship::Declared => UiRelationship::Declared,
                        EvidenceRelationship::Inferred => UiRelationship::Inferred,
                    },
                }
            })
            .collect(),
        facts: row
            .candidate
            .evidence
            .iter()
            .map(|fact| EvidenceFact {
                source: evidence_source(fact.source).into(),
                kind: evidence_kind(fact.kind).into(),
                polarity: match fact.polarity {
                    EvidencePolarity::Positive => UiPolarity::Positive,
                    EvidencePolarity::Negative => UiPolarity::Negative,
                },
                observed_at: format!("{} UTC", utc_label(fact.observed_at.get())).into(),
                reason: safe_display(&fact.explanation).into(),
            })
            .collect(),
    }
}
