//! Separate selected-product component registration graph. These observations
//! are not file candidates and do not grant removal or same-file ownership.
use super::{ui_reason, ui_status};
use crate::{
    app::{Command, Desktop, ListNext, ListOpen, ListPrevious},
    evidence_scan::{EvidenceSession, safe_display},
    views::control,
};
use gpui::{Div, ElementId, Window, div, prelude::*, px};
use rustyclear_domain::{
    EvidenceCoverageStatus, EvidenceMsiComponent, EvidenceMsiContext, EvidenceMsiCoverage,
    EvidenceMsiKeyPathStatus, EvidenceMsiRegistryCoverage, EvidenceMsiRegistryOrigin,
    EvidenceMsiRegistryOutcome, EvidenceMsiRegistryRelation, EvidenceMsiRegistryReport,
    EvidenceMsiRegistryScope, EvidenceMsiReport, EvidenceMsiScope, EvidenceMsiServiceCoverage,
    EvidenceMsiServiceOutcome, EvidenceMsiServiceReport, EvidenceMsiServiceScope,
    EvidenceObjectKind, EvidenceServiceAccount, EvidenceServiceStart, EvidenceServiceState,
    EvidenceTaskAnchorAvailability, IdentityKey, MsiContext, ObjectLocation,
};
use rustyclear_ui::{
    components::{
        ButtonState, ButtonVariant, button,
        evidence::msi::{
            MsiClientCoverageRow, MsiClientRow, MsiComponentDetailsData, MsiComponentRowData,
            MsiCoverageData, MsiEvidenceContext, MsiKeyPathStatus, MsiRegistryCoverageData,
            MsiRegistryKeyData, MsiRegistryOrigin, MsiRegistryOutcome, MsiRegistryRelationData,
            MsiServiceAccount, MsiServiceCoverageData, MsiServiceNodeData, MsiServiceOutcome,
            MsiServiceRelationData, MsiServiceStart, MsiServiceState, MsiTaskAnchorAvailability,
            msi_component_details, msi_component_row, msi_components_table, msi_coverage_panel,
            msi_registry_context_panel, msi_registry_coverage_panel, msi_service_context_panel,
            msi_service_coverage_panel,
        },
    },
    theme::{ColorRole, Palette, Spacing, TextStyle, geometry},
};

pub(super) fn scope_label(scope: EvidenceMsiScope) -> &'static str {
    match scope {
        EvidenceMsiScope::NotRequested => "MSI-компоненты: не запрошены",
        EvidenceMsiScope::SelectedProductComponents => "MSI-компоненты: точный продукт",
    }
}

pub(super) fn registry_scope_label(scope: EvidenceMsiRegistryScope) -> &'static str {
    match scope {
        EvidenceMsiRegistryScope::NotRequested => "MSI-ключи: не запрошены",
        EvidenceMsiRegistryScope::SelectedSharedKeyContexts => "MSI-ключи: точные контексты",
    }
}
pub(super) fn service_scope_label(scope: EvidenceMsiServiceScope) -> &'static str {
    match scope {
        EvidenceMsiServiceScope::NotRequested => "Службы MSI: не запрошены",
        EvidenceMsiServiceScope::SelectedMachineServices => "Службы MSI: точные машинные контексты",
    }
}
pub(super) fn service_eligible(session: &EvidenceSession) -> bool {
    matches!(
        session.scope.msi_selected.as_ref(),
        Some(IdentityKey::Msi {
            context: MsiContext::Machine,
            ..
        })
    )
}
pub(super) fn selected_label(identity: &IdentityKey) -> Option<String> {
    let IdentityKey::Msi {
        product_code,
        context,
    } = identity
    else {
        return None;
    };
    let context = match context {
        MsiContext::Machine => "машинная регистрация",
        MsiContext::UserManaged(_) => "текущий пользователь (managed)",
        MsiContext::UserUnmanaged(_) => "текущий пользователь (unmanaged)",
    };
    Some(format!("ProductCode: {product_code} · {context}"))
}

fn ui_context(context: EvidenceMsiContext) -> MsiEvidenceContext {
    match context {
        EvidenceMsiContext::Machine => MsiEvidenceContext::Machine,
        EvidenceMsiContext::CurrentUserManaged => MsiEvidenceContext::CurrentUserManaged,
        EvidenceMsiContext::CurrentUserUnmanaged => MsiEvidenceContext::CurrentUserUnmanaged,
    }
}

pub(super) fn coverage_panel(coverage: &EvidenceMsiCoverage, palette: Palette) -> Div {
    msi_coverage_panel(
        &[MsiCoverageData {
            context: coverage.context.map(ui_context),
            status: ui_status(coverage.status),
            reason: ui_reason(coverage.reason),
            indexed: coverage.indexed,
            matched: coverage.matched,
            emitted: coverage.emitted,
            api_attempts: coverage.api_attempts,
            issues: coverage.issues,
            known_clients_limited: coverage.known_clients_limited,
        }],
        palette,
    )
}

pub(super) fn registry_coverage_panel(
    coverage: Option<&EvidenceMsiRegistryCoverage>,
    palette: Palette,
) -> Div {
    let data = coverage.map(|coverage| MsiRegistryCoverageData {
        status: ui_status(coverage.status),
        reason: ui_reason(coverage.reason),
        components: coverage.components,
        registry_locators: coverage.registry_locators,
        eligible: coverage.eligible,
        emitted: coverage.emitted,
        metadata_attempts: coverage.metadata_attempts,
        issues: coverage.issues,
    });
    msi_registry_coverage_panel(data.as_ref(), palette)
}
pub(super) fn registry_report_partial(report: &EvidenceMsiRegistryReport) -> bool {
    report.coverage.status != EvidenceCoverageStatus::Complete || report.coverage.issues != 0
}
fn registry_report(session: &EvidenceSession) -> Option<&EvidenceMsiRegistryReport> {
    session.result.as_ref()?.msi_registry.as_ref()
}
fn registry_relation<'a>(
    session: &'a EvidenceSession,
    component: &EvidenceMsiComponent,
) -> Option<&'a EvidenceMsiRegistryRelation> {
    registry_report(session)?
        .relations
        .iter()
        .find(|relation| relation.component_code == component.component_code)
}
fn registry_outcome(outcome: EvidenceMsiRegistryOutcome) -> MsiRegistryOutcome {
    match outcome {
        EvidenceMsiRegistryOutcome::NotChecked => MsiRegistryOutcome::NotChecked,
        EvidenceMsiRegistryOutcome::NoLocalRegistryLocator => {
            MsiRegistryOutcome::NoLocalRegistryLocator
        }
        EvidenceMsiRegistryOutcome::AmbiguousValue => MsiRegistryOutcome::AmbiguousValue,
        EvidenceMsiRegistryOutcome::UnsupportedHiveView => MsiRegistryOutcome::UnsupportedHiveView,
        EvidenceMsiRegistryOutcome::UnapprovedKey => MsiRegistryOutcome::UnapprovedKey,
        EvidenceMsiRegistryOutcome::LocatorUnavailable => MsiRegistryOutcome::LocatorUnavailable,
        EvidenceMsiRegistryOutcome::KeyUnavailable => MsiRegistryOutcome::KeyUnavailable,
        EvidenceMsiRegistryOutcome::KeyChanged => MsiRegistryOutcome::KeyChanged,
        EvidenceMsiRegistryOutcome::ObservedKey => MsiRegistryOutcome::ObservedKey,
    }
}
fn registry_relation_panel(
    session: &EvidenceSession,
    component: &EvidenceMsiComponent,
    palette: Palette,
) -> Div {
    let data = registry_relation(session, component).map(|relation| {
        let node = if relation.outcome == EvidenceMsiRegistryOutcome::ObservedKey {
            relation
                .node_id
                .and_then(|id| {
                    registry_report(session)?
                        .nodes
                        .iter()
                        .find(|node| node.id == id)
                })
                .map(|node| MsiRegistryKeyData {
                    origin: match node.key.origin {
                        EvidenceMsiRegistryOrigin::OwnSoftwareKey => {
                            MsiRegistryOrigin::OwnSoftwareKey
                        }
                        EvidenceMsiRegistryOrigin::MachineAppPathsKey => {
                            MsiRegistryOrigin::MachineAppPathsKey
                        }
                        EvidenceMsiRegistryOrigin::MachineTypeLibKey => {
                            MsiRegistryOrigin::MachineTypeLibKey
                        }
                    },
                    location: safe_display(&node.key.key.display_lossy()).into(),
                    last_write: super::filetime_label(node.key.last_write).into(),
                    subkeys: node.key.subkeys,
                    values: node.key.values,
                    existing_object: node.existing_object.is_some(),
                })
        } else {
            None
        };
        MsiRegistryRelationData {
            outcome: registry_outcome(relation.outcome),
            observed_at: format!("{} UTC", super::utc_label(relation.observed_at.get())).into(),
            node,
        }
    });
    msi_registry_context_panel(data.as_ref(), palette)
}
pub(super) fn service_coverage_panel(
    coverage: Option<&EvidenceMsiServiceCoverage>,
    task_anchor: Option<EvidenceTaskAnchorAvailability>,
    palette: Palette,
) -> Div {
    let data = coverage.map(|coverage| MsiServiceCoverageData {
        status: ui_status(coverage.status),
        reason: ui_reason(coverage.reason),
        components: coverage.components,
        service_locators: coverage.service_locators,
        eligible: coverage.eligible,
        locator_attempts: coverage.locator_attempts,
        emitted: coverage.emitted,
        api_attempts: coverage.api_attempts,
        issues: coverage.issues,
        task_anchor: task_anchor.map(|anchor| match anchor {
            EvidenceTaskAnchorAvailability::UnavailableNoExactAnchor => {
                MsiTaskAnchorAvailability::UnavailableNoExactAnchor
            }
        }),
    });
    msi_service_coverage_panel(data.as_ref(), palette)
}
pub(super) fn service_report_partial(report: &EvidenceMsiServiceReport) -> bool {
    report.coverage.status != EvidenceCoverageStatus::Complete || report.coverage.issues != 0
}
fn service_report(session: &EvidenceSession) -> Option<&EvidenceMsiServiceReport> {
    session.result.as_ref()?.msi_services.as_ref()
}
fn service_outcome(outcome: EvidenceMsiServiceOutcome) -> MsiServiceOutcome {
    match outcome {
        EvidenceMsiServiceOutcome::NotChecked => MsiServiceOutcome::NotChecked,
        EvidenceMsiServiceOutcome::NoObservedRoot => MsiServiceOutcome::NoObservedRoot,
        EvidenceMsiServiceOutcome::NoExactTerminalLocator => {
            MsiServiceOutcome::NoExactTerminalLocator
        }
        EvidenceMsiServiceOutcome::UnsupportedLocator => MsiServiceOutcome::UnsupportedLocator,
        EvidenceMsiServiceOutcome::LocatorUnavailable => MsiServiceOutcome::LocatorUnavailable,
        EvidenceMsiServiceOutcome::ServiceUnavailable => MsiServiceOutcome::ServiceUnavailable,
        EvidenceMsiServiceOutcome::UnsupportedConfig => MsiServiceOutcome::UnsupportedConfig,
        EvidenceMsiServiceOutcome::NoMatchingObservedFile => {
            MsiServiceOutcome::NoMatchingObservedFile
        }
        EvidenceMsiServiceOutcome::Changed => MsiServiceOutcome::Changed,
        EvidenceMsiServiceOutcome::Limit => MsiServiceOutcome::Limit,
        EvidenceMsiServiceOutcome::ObservedService => MsiServiceOutcome::ObservedService,
    }
}
fn service_relation_panel(
    session: &EvidenceSession,
    component: &EvidenceMsiComponent,
    palette: Palette,
) -> Div {
    let data = service_report(session).and_then(|report| {
        let relation = report
            .relations
            .iter()
            .find(|relation| relation.component_code == component.component_code)?;
        let node = if relation.outcome == EvidenceMsiServiceOutcome::ObservedService {
            relation
                .node
                .and_then(|id| report.nodes.iter().find(|node| node.id == id))
                .map(|node| {
                    let observed_file = session.result.as_ref().and_then(|result| {
                        result.rows.iter().find_map(|row| {
                            let object = &row.candidate.object;
                            if object.id != node.file_object || row.kind != EvidenceObjectKind::File
                            {
                                return None;
                            }
                            match &object.location {
                                ObjectLocation::File {
                                    path,
                                    identity: Some(identity),
                                    ..
                                } if *identity == node.file_identity => {
                                    let path = path.display_lossy();
                                    let name = path.rsplit('\\').next()?;
                                    Some(safe_display(name).into())
                                }
                                _ => None,
                            }
                        })
                    });
                    MsiServiceNodeData {
                        name: safe_display(&node.metadata.name.display_lossy()).into(),
                        start: match node.metadata.start {
                            EvidenceServiceStart::Automatic => MsiServiceStart::Automatic,
                            EvidenceServiceStart::Demand => MsiServiceStart::Demand,
                            EvidenceServiceStart::Disabled => MsiServiceStart::Disabled,
                        },
                        state: match node.metadata.state {
                            EvidenceServiceState::Stopped => MsiServiceState::Stopped,
                            EvidenceServiceState::StartPending => MsiServiceState::StartPending,
                            EvidenceServiceState::StopPending => MsiServiceState::StopPending,
                            EvidenceServiceState::Running => MsiServiceState::Running,
                            EvidenceServiceState::ContinuePending => {
                                MsiServiceState::ContinuePending
                            }
                            EvidenceServiceState::PausePending => MsiServiceState::PausePending,
                            EvidenceServiceState::Paused => MsiServiceState::Paused,
                        },
                        account: match node.metadata.account {
                            EvidenceServiceAccount::LocalSystem => MsiServiceAccount::LocalSystem,
                            EvidenceServiceAccount::LocalService => MsiServiceAccount::LocalService,
                            EvidenceServiceAccount::NetworkService => {
                                MsiServiceAccount::NetworkService
                            }
                            EvidenceServiceAccount::Other => MsiServiceAccount::Other,
                        },
                        dependency_count: node.metadata.dependency_count,
                        arguments_present: node.metadata.arguments_present,
                        observed_file,
                    }
                })
        } else {
            None
        };
        Some(MsiServiceRelationData {
            outcome: service_outcome(relation.outcome),
            observed_at: format!("{} UTC", super::utc_label(relation.observed_at.get())).into(),
            node,
        })
    });
    msi_service_context_panel(data.as_ref(), palette)
}
fn component_partial(component: &EvidenceMsiComponent) -> bool {
    component
        .client_coverage
        .iter()
        .any(|coverage| coverage.status != EvidenceCoverageStatus::Complete || coverage.issues != 0)
}
pub(super) fn report_partial(report: &EvidenceMsiReport) -> bool {
    report.coverage.status != EvidenceCoverageStatus::Complete
        || report.coverage.issues != 0
        || report.coverage.known_clients_limited
        || report.components.iter().any(component_partial)
}

fn row_data(session: &EvidenceSession, component: &EvidenceMsiComponent) -> MsiComponentRowData {
    MsiComponentRowData {
        key: ElementId::Uuid(component.component_code),
        title: component.component_code.to_string().into(),
        key_path: match component.key_path_status {
            EvidenceMsiKeyPathStatus::NotChecked => MsiKeyPathStatus::NotChecked,
            EvidenceMsiKeyPathStatus::NotLocal => MsiKeyPathStatus::NotLocal,
            EvidenceMsiKeyPathStatus::RegistryReference => MsiKeyPathStatus::RegistryReference,
            EvidenceMsiKeyPathStatus::OutsideOrUnobserved => MsiKeyPathStatus::OutsideOrUnobserved,
            EvidenceMsiKeyPathStatus::PhysicalMismatch => MsiKeyPathStatus::PhysicalMismatch,
            EvidenceMsiKeyPathStatus::MatchedObservedFile => MsiKeyPathStatus::MatchedObservedFile,
            EvidenceMsiKeyPathStatus::Unavailable => MsiKeyPathStatus::Unavailable,
        },
        selected_clients: component
            .client_coverage
            .iter()
            .map(|row| row.selected)
            .fold(0u32, u32::saturating_add),
        known_clients: component
            .client_coverage
            .iter()
            .map(|row| row.known)
            .fold(0u32, u32::saturating_add),
        unknown_clients: component
            .client_coverage
            .iter()
            .map(|row| row.unknown)
            .fold(0u32, u32::saturating_add),
        partial: component_partial(component),
        file_linked: component.file_object.is_some(),
        registry_context: registry_relation(session, component)
            .map(|relation| registry_outcome(relation.outcome)),
    }
}

fn details_data(
    desktop: &Desktop,
    session: &EvidenceSession,
    component: &EvidenceMsiComponent,
) -> MsiComponentDetailsData {
    // Selected membership is shown only when the exact native coverage
    // recorded it. Peer product codes, unknown names and SIDs never appear.
    let mut clients: Vec<_> = component
        .client_coverage
        .iter()
        .filter(|coverage| coverage.selected > 0)
        .map(|coverage| MsiClientRow {
            context: ui_context(coverage.context),
            application: safe_display(&session.binding.target.name).into(),
            selected: true,
        })
        .collect();
    clients.extend(
        component
            .clients
            .iter()
            .filter(|edge| edge.application_id != session.binding.target.application_id)
            .map(|edge| MsiClientRow {
                context: ui_context(edge.context),
                application: desktop
                    .inventory
                    .catalog
                    .iter()
                    .find(|app| {
                        app.application.id == edge.application_id
                            && app.stable_id
                            && app.observation.is_some()
                    })
                    .map_or_else(
                        || "Известная локальная регистрация".into(),
                        |app| safe_display(&app.application.name).into(),
                    ),
                selected: false,
            }),
    );
    MsiComponentDetailsData {
        row: row_data(session, component),
        observed_at: format!("{} UTC", super::utc_label(component.observed_at.get())).into(),
        clients,
        coverage: component
            .client_coverage
            .iter()
            .map(|coverage| MsiClientCoverageRow {
                context: ui_context(coverage.context),
                status: ui_status(coverage.status),
                observed: coverage.observed,
                selected: coverage.selected,
                known: coverage.known,
                unknown: coverage.unknown,
                issues: coverage.issues,
            })
            .collect(),
    }
}

fn inspector(
    desktop: &Desktop,
    session: &EvidenceSession,
    component: &EvidenceMsiComponent,
    generation: u64,
    palette: Palette,
    cx: &Context<Desktop>,
) -> Div {
    let data = details_data(desktop, session, component);
    div()
        .flex_1()
        .min_h_0()
        .min_w_0()
        .flex()
        .flex_col()
        .gap(Spacing::S4.px())
        .child(control(
            button(
                "evidence-msi-close-details",
                "К списку компонентов",
                ButtonVariant::Secondary,
                ButtonState::Enabled,
                palette,
            ),
            &desktop.evidence_msi_detail_focus,
            Command::CloseEvidenceMsiInspector(generation),
            cx,
        ))
        .child(
            div()
                .id("evidence-msi-details-scroll")
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(Spacing::S8.px())
                        .child(msi_component_details(&data, palette))
                        .when(
                            session.scope.msi_registry_scope
                                == EvidenceMsiRegistryScope::SelectedSharedKeyContexts,
                            |this| this.child(registry_relation_panel(session, component, palette)),
                        )
                        .when(
                            session.scope.msi_service_scope
                                == EvidenceMsiServiceScope::SelectedMachineServices,
                            |this| this.child(service_relation_panel(session, component, palette)),
                        ),
                ),
        )
}

pub(super) fn report_screen(
    desktop: &Desktop,
    session: &EvidenceSession,
    generation: u64,
    window: &Window,
    palette: Palette,
    cx: &Context<Desktop>,
) -> Div {
    let Some(report) = session
        .result
        .as_ref()
        .and_then(|result| result.msi.as_ref())
    else {
        return div();
    };
    let narrow = window.viewport_size().width < px(geometry::INSPECTOR_OVERLAY_THRESHOLD);
    let mut content = div()
        .flex_1()
        .min_h_0()
        .min_w_0()
        .flex()
        .flex_col()
        .gap(Spacing::S8.px())
        .child(
            div()
                .flex()
                .flex_wrap()
                .items_center()
                .gap(Spacing::S8.px())
                .child(control(
                    button(
                        "evidence-msi-show",
                        "К связанным объектам",
                        ButtonVariant::Secondary,
                        ButtonState::Enabled,
                        palette,
                    ),
                    &desktop.evidence_msi_focus,
                    Command::ToggleEvidenceMsi(generation),
                    cx,
                ))
                .child(
                    TextStyle::SectionTitle
                        .apply(div().child("Компоненты MSI · связи регистраций")),
                ),
        );
    if narrow && let Some(component) = session.inspected_msi() {
        return content.child(inspector(
            desktop, session, component, generation, palette, cx,
        ));
    }
    if session.show_msi_coverage || report.components.is_empty() {
        let coverage=div().flex().flex_col().gap(Spacing::S8.px()).child(coverage_panel(&report.coverage,palette))
            .when(session.scope.msi_registry_scope==EvidenceMsiRegistryScope::SelectedSharedKeyContexts,|this|this.child(registry_coverage_panel(registry_report(session).map(|result|&result.coverage),palette)))
            .when(session.scope.msi_service_scope==EvidenceMsiServiceScope::SelectedMachineServices,|this| {
                let report=service_report(session);
                this.child(service_coverage_panel(report.map(|report|&report.coverage),report.map(|report|report.task_anchor),palette))
            })
            .when(report.components.is_empty(),|this|this.child(TextStyle::Body.apply(div().whitespace_normal().child("Компонентные связи не получены. Смотрите фактический статус покрытия; это не доказывает отсутствие компонентов."))));
        return content
            .when(session.show_msi_coverage, |this| {
                this.child(control(
                    button(
                        "evidence-msi-coverage",
                        "К списку компонентов",
                        ButtonVariant::Secondary,
                        ButtonState::Enabled,
                        palette,
                    ),
                    &desktop.evidence_msi_coverage_focus,
                    Command::ToggleEvidenceMsiCoverage(generation),
                    cx,
                ))
            })
            .child(
                div()
                    .id("evidence-msi-coverage-scroll")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .child(coverage),
            );
    }
    content=content.child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(ColorRole::TextSecondary)).child(format!(
        "Компонентов: {}. Это связи регистраций, не равенство файлов или право на удаление; в число файловых кандидатов не входят.",
        report.components.len()
    )))).child(control(button("evidence-msi-coverage","Покрытие индекса MSI",ButtonVariant::Secondary,ButtonState::Enabled,palette),&desktop.evidence_msi_coverage_focus,Command::ToggleEvidenceMsiCoverage(generation),cx));
    content=content.when_some(registry_report(session),|this,report|this.child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(ColorRole::TextSecondary)).child(format!("Контекстов ключей MSI: {} · подтверждённых связей компонентов: {}. Это не кандидаты удаления.",report.nodes.len(),report.coverage.emitted)))));
    let table = msi_components_table(
        report.components.len(),
        session.msi_scroll.clone(),
        session.msi_horizontal.clone(),
        cx.processor(move |this, range: std::ops::Range<usize>, window, cx| {
            let Some(session) = this
                .evidence
                .active
                .as_ref()
                .filter(|session| session.show_msi && this.evidence.generation() == generation)
            else {
                return Vec::new();
            };
            range
                .filter_map(|index| {
                    let component = session.msi_component(index)?;
                    let row = row_data(session, component);
                    let focused = session.msi_focused == Some(index)
                        && this.evidence_msi_list_focus.is_focused(window);
                    let selected = session.msi_inspected == Some(index);
                    let code = component.component_code.to_string();
                    let view = cx.weak_entity();
                    Some(msi_component_row(
                        &row,
                        index,
                        focused,
                        selected,
                        palette,
                        move |clicked, window, cx| {
                            if let Some(view) = view.upgrade() {
                                view.update(cx, |this, cx| {
                                    this.inspect_evidence_msi(
                                        generation, clicked, &code, window, cx,
                                    )
                                });
                            }
                        },
                    ))
                })
                .collect()
        }),
        palette,
    );
    let list = div()
        .id("evidence-msi-list-focus")
        .flex_1()
        .min_h_0()
        .min_w_0()
        .flex()
        .flex_col()
        .border_1()
        .border_color(palette.color(ColorRole::Border))
        .focus(move |style| style.border_color(palette.color(ColorRole::Focus)))
        .track_focus(&desktop.evidence_msi_list_focus)
        .tab_stop(true)
        .key_context("RustyClearEvidenceList")
        .on_action(cx.listener(|this, _: &ListNext, _, cx| {
            this.step_evidence_msi(true, cx);
            cx.stop_propagation();
        }))
        .on_action(cx.listener(|this, _: &ListPrevious, _, cx| {
            this.step_evidence_msi(false, cx);
            cx.stop_propagation();
        }))
        .on_action(cx.listener(|this, _: &ListOpen, window, cx| {
            this.inspect_focused_evidence_msi(window, cx);
            cx.stop_propagation();
        }))
        .child(table);
    content.child(
        div()
            .flex_1()
            .min_h_0()
            .min_w_0()
            .flex()
            .gap(Spacing::S8.px())
            .child(list)
            .when_some(session.inspected_msi(), |this, component| {
                this.child(
                    div()
                        .w(px(geometry::INSPECTOR_WIDTH))
                        .flex_shrink_0()
                        .min_h_0()
                        .flex()
                        .flex_col()
                        .child(inspector(
                            desktop, session, component, generation, palette, cx,
                        )),
                )
            }),
    )
}
