//! Present only actual immutable local rule metadata and committed evaluations.
use crate::{
    app::Desktop,
    evidence_scan::safe_display,
    local_rules::{RuleEvaluationState, definition_displayable, identity_label},
};
use gpui::{Div, ElementId, div, prelude::*};
use rustyclear_domain::{
    ApplicationId, ApplicationScope, EvidenceObjectKind, EvidenceScanResult, LocalRuleDefinition,
    ObjectLocation, RegistryHive, RegistryValueName, RegistryView, RuleEffect,
    RuleEvaluationStatus, RuleMissingEvidence, RuleReference,
};
use rustyclear_storage::{RuleChange, RuleChangeKind, RuleSummary};
use rustyclear_ui::{
    components::local_rules::{
        LocalRuleAnchorData, LocalRuleChangeData, LocalRuleChangeKind, LocalRuleEffect,
        LocalRuleEvaluationData, LocalRuleEvaluationReportData, LocalRuleEvaluationStatus,
        LocalRuleMissingEvidence, LocalRuleRequirementsData, LocalRuleRevisionData,
        LocalRuleRowData, local_rule_evaluation_panel,
    },
    theme::{ColorRole, Palette, TextStyle},
};

pub(super) fn effect(value: RuleEffect) -> LocalRuleEffect {
    match value {
        RuleEffect::Exclude => LocalRuleEffect::Exclude,
        RuleEffect::RequireReview => LocalRuleEffect::RequireReview,
    }
}
pub(super) fn effect_label(value: RuleEffect) -> &'static str {
    match value {
        RuleEffect::Exclude => "Исключение",
        RuleEffect::RequireReview => "Ручная проверка",
    }
}
fn app_label(desktop: &Desktop, id: ApplicationId) -> String {
    desktop
        .inventory
        .catalog
        .iter()
        .find(|row| row.stable_id && row.application.id == id)
        .map_or_else(
            || "Локальная регистрация (имя сейчас недоступно)".into(),
            |row| safe_display(&row.application.name),
        )
}
fn hive_label(hive: &RegistryHive) -> &'static str {
    match hive {
        RegistryHive::Machine => "HKLM",
        RegistryHive::User(_) => "HKCU (текущий пользователь)",
    }
}
fn view_label(view: RegistryView) -> &'static str {
    match view {
        RegistryView::View32 => "32-bit",
        RegistryView::View64 => "64-bit",
        RegistryView::Shared => "Shared",
    }
}
fn selector(definition: &LocalRuleDefinition) -> (String, String, String) {
    if !definition_displayable(definition) {
        return (
            "Неполное отображение".into(),
            "Точный селектор нельзя безопасно показать; активация недоступна".into(),
            "Прежняя запись; новое согласие не подтверждено".into(),
        );
    }
    match &definition.reference {
        RuleReference::File {
            origin,
            relative,
            kind,
            ..
        } => {
            let source = match origin {
                rustyclear_domain::EvidenceFileOrigin::StandardInstallRoot => "стандартный корень",
                rustyclear_domain::EvidenceFileOrigin::SelectedLocalLowRoot => "LocalLow",
                rustyclear_domain::EvidenceFileOrigin::SelectedProgramDataRoot => "ProgramData",
                rustyclear_domain::EvidenceFileOrigin::DirectShortcut => {
                    "ярлык (неподдерживаемая ссылка)"
                }
            };
            (
                if *kind == EvidenceObjectKind::Directory {
                    "Каталог".into()
                } else {
                    "Файл".into()
                },
                format!(
                    "Относительно подтверждённого корня: {}",
                    relative
                        .iter()
                        .map(|part| part.display_lossy())
                        .collect::<Vec<_>>()
                        .join(r"\")
                ),
                format!(
                    "Источник: {source}; физические идентификаторы корня и объекта зафиксированы. Повторное точное совпадение обязательно, принадлежность не установлена."
                ),
            )
        }
        RuleReference::RegistryKey {
            hive,
            view,
            key,
            origin,
            ..
        } => (
            "Ключ реестра".into(),
            format!(
                r"{} [{}]\{}",
                hive_label(hive),
                view_label(*view),
                key.display_lossy()
            ),
            format!(
                "Точная наблюдавшаяся запись {}; без значения и без разрешения на действие.",
                origin_label(*origin)
            ),
        ),
        RuleReference::RegistryValue {
            hive,
            view,
            key,
            value,
            value_type,
            byte_count,
            origin,
            ..
        } => {
            let value = match value {
                RegistryValueName::Default => "Безымянное (по умолчанию)".into(),
                RegistryValueName::Named(name) => format!("Именованное: {}", name.display_lossy()),
            };
            (
                "Значение реестра".into(),
                format!(
                    r"{} [{}]\{} · {} · тип {} · {} байт",
                    hive_label(hive),
                    view_label(*view),
                    key.display_lossy(),
                    value,
                    value_type,
                    byte_count
                ),
                format!(
                    "Точная метаданная запись {}; только имя, тип и длина, без данных.",
                    origin_label(*origin)
                ),
            )
        }
    }
}
fn origin_label(origin: rustyclear_domain::EvidenceOrigin) -> &'static str {
    use rustyclear_domain::EvidenceOrigin as O;
    match origin {
        O::ExactRegistration => "выбранной регистрации",
        O::AppPaths => "App Paths",
        _ => "неподдерживаемого источника",
    }
}
pub(super) fn revision_data(
    desktop: &Desktop,
    definition: &LocalRuleDefinition,
) -> LocalRuleRevisionData {
    let (kind, location, proof) = selector(definition);
    LocalRuleRevisionData {
        revision: definition.version.revision,
        effect: effect(definition.effect),
        created_at: format!("{} UTC", super::utc_label(definition.created_at.get())).into(),
        anchor: LocalRuleAnchorData {
            application: app_label(desktop, definition.application_id).into(),
            scope: format!(
                "{} · {}",
                match &definition.scope {
                    ApplicationScope::Machine => "Компьютер",
                    ApplicationScope::User(_) => "Текущий пользователь (SID скрыт)",
                    _ => "Не подтверждена",
                },
                identity_label(&definition.identity).unwrap_or_else(|| {
                    "Точную регистрацию нельзя безопасно показать; активация недоступна".into()
                })
            )
            .into(),
            kind: kind.into(),
            location: location.into(),
            proof: proof.into(),
            captured: format!(
                "Сохранённое наблюдение {} · версия плана {}",
                definition.captured.scan_id,
                definition.captured.plan_revision.get()
            )
            .into(),
        },
        requirements: LocalRuleRequirementsData {
            complete_source: definition.requirements.complete_source,
            single_link: definition.requirements.single_link,
            no_other_observed_owner: definition.requirements.no_other_observed_owner,
        },
    }
}
pub(super) fn row_data(desktop: &Desktop, summary: &RuleSummary) -> LocalRuleRowData {
    let (_, location, _) = selector(&summary.latest);
    LocalRuleRowData {
        key: ElementId::Uuid(summary.latest.version.id.as_uuid()),
        title: format!(
            "{} · {}",
            app_label(desktop, summary.latest.application_id),
            location
        )
        .into(),
        effect: effect(summary.latest.effect),
        latest_revision: summary.latest.version.revision,
        active_revision: summary.active_revision,
        active_effect: summary.active_effect.map(effect),
    }
}
pub(super) fn change_data(change: &RuleChange) -> LocalRuleChangeData {
    LocalRuleChangeData {
        kind: match change.kind {
            RuleChangeKind::Created => LocalRuleChangeKind::Created,
            RuleChangeKind::Revised => LocalRuleChangeKind::Revised,
            RuleChangeKind::Activated => LocalRuleChangeKind::Activated,
            RuleChangeKind::RolledBack => LocalRuleChangeKind::RolledBack,
            RuleChangeKind::Deactivated => LocalRuleChangeKind::Deactivated,
        },
        when: format!("{} UTC", super::utc_label(change.at.get())).into(),
        revision: change.revision,
        prior_active: change.previous_active,
        new_active: change.next_active,
    }
}
fn object_label(location: &ObjectLocation) -> String {
    match location {
        ObjectLocation::File { path, .. } => safe_display(&path.display_lossy()),
        ObjectLocation::RegistryKey { hive, view, key } => format!(
            r"{} [{}]\{}",
            hive_label(hive),
            view_label(*view),
            safe_display(&key.display_lossy())
        ),
        ObjectLocation::RegistryValue {
            hive,
            view,
            key,
            value,
            ..
        } => {
            let value = match value {
                RegistryValueName::Default => "Безымянное (по умолчанию)".into(),
                RegistryValueName::Named(name) => {
                    format!("Именованное: {}", safe_display(&name.display_lossy()))
                }
            };
            format!(
                r"{} [{}]\{} · {}",
                hive_label(hive),
                view_label(*view),
                safe_display(&key.display_lossy()),
                value
            )
        }
        _ => "Неподдерживаемое наблюдение".into(),
    }
}
pub(crate) fn evaluation_panel(
    evaluation: &RuleEvaluationState,
    result: Option<&EvidenceScanResult>,
    palette: Palette,
) -> Div {
    let data = match (evaluation, result) {
        (RuleEvaluationState::Ready(report, provenance), Some(result))
            if report.scan_id == result.id =>
        {
            Some(LocalRuleEvaluationReportData {
                generation: format!(
                    "{} · наблюдение {} · поколение правил {}",
                    provenance.label(),
                    report.scan_id,
                    report.generation
                )
                .into(),
                rows: report
                    .evaluations
                    .iter()
                    .map(|row| LocalRuleEvaluationData {
                        title: format!("Локальное правило {}", row.version.id).into(),
                        revision: row.version.revision,
                        effect: effect(row.effect),
                        status: match row.status {
                            RuleEvaluationStatus::Matched => LocalRuleEvaluationStatus::Matched,
                            RuleEvaluationStatus::NotObserved => {
                                LocalRuleEvaluationStatus::NotObserved
                            }
                            RuleEvaluationStatus::MissingEvidence => {
                                LocalRuleEvaluationStatus::MissingEvidence
                            }
                            RuleEvaluationStatus::Ambiguous => LocalRuleEvaluationStatus::Ambiguous,
                        },
                        object: row
                            .object_id
                            .and_then(|id| {
                                result
                                    .rows
                                    .iter()
                                    .find(|candidate| candidate.candidate.object.id == id)
                            })
                            .map(|candidate| {
                                object_label(&candidate.candidate.object.location).into()
                            }),
                        missing: row
                            .missing
                            .iter()
                            .map(|reason| match reason {
                                RuleMissingEvidence::CompleteSource => {
                                    LocalRuleMissingEvidence::CompleteSource
                                }
                                RuleMissingEvidence::SingleLink => {
                                    LocalRuleMissingEvidence::SingleLink
                                }
                                RuleMissingEvidence::NoOtherObservedOwner => {
                                    LocalRuleMissingEvidence::NoOtherObservedOwner
                                }
                            })
                            .collect(),
                    })
                    .collect(),
            })
        }
        _ => None,
    };
    let mut panel = div()
        .flex()
        .flex_col()
        .child(local_rule_evaluation_panel(data.as_ref(), palette));
    if let RuleEvaluationState::Error(error) = evaluation {
        panel = panel.child(
            TextStyle::Body.apply(
                div()
                    .whitespace_normal()
                    .text_color(palette.color(ColorRole::Warning))
                    .child(error.clone()),
            ),
        );
    } else if matches!(evaluation, RuleEvaluationState::Ready(..)) && data.is_none() {
        panel = panel.child(
            TextStyle::Body.apply(
                div()
                    .whitespace_normal()
                    .child("Оценка относится к другому наблюдению; она не применяется."),
            ),
        );
    }
    panel
}
