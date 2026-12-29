use gpui::{Div, ParentElement, SharedString, Styled, div};

use crate::theme::{ColorRole as C, Palette, Radius, Spacing, TextStyle};

use super::{LOCAL_RULE_LIST_LIMIT, LocalRuleEffect, fact, notice, section};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalRuleEvaluationStatus {
    Matched,
    NotObserved,
    MissingEvidence,
    Ambiguous,
}

impl LocalRuleEvaluationStatus {
    const fn label(self) -> &'static str {
        match self {
            Self::Matched => "Совпадение",
            Self::NotObserved => "Объект не наблюдался",
            Self::MissingEvidence => "Не хватает подтверждений",
            Self::Ambiguous => "Неоднозначное совпадение",
        }
    }

    const fn detail(self) -> &'static str {
        match self {
            Self::Matched => {
                "Точная привязка совпала в проверенном отчёте. Эффект относится только к исключению или ручной проверке, не к системному действию."
            }
            Self::NotObserved => {
                "В текущем проверенном отчёте совпадающий объект не получен. Это не доказательство отсутствия объекта за пределами проверенной области."
            }
            Self::MissingEvidence => {
                "Обязательные дополнительные условия правила не подтверждены. Эффект не применяется."
            }
            Self::Ambiguous => {
                "Однозначная точная привязка правила не подтверждена. Эффект не применяется."
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalRuleMissingEvidence {
    CompleteSource,
    SingleLink,
    NoOtherObservedOwner,
}
impl LocalRuleMissingEvidence {
    const fn label(self) -> &'static str {
        match self {
            Self::CompleteSource => "Полнота выбранного источника не подтверждена.",
            Self::SingleLink => "Одна жёсткая ссылка файла не подтверждена.",
            Self::NoOtherObservedOwner => {
                "Не подтверждено условие об отсутствии других наблюдавшихся владельцев."
            }
        }
    }
}

#[derive(Clone)]
pub struct LocalRuleEvaluationData {
    pub title: SharedString,
    pub revision: u32,
    pub effect: LocalRuleEffect,
    pub status: LocalRuleEvaluationStatus,
    /// Sanitized actual observed object label, if available for presentation.
    /// No raw ObjectId fallback or non-matching location.
    pub object: Option<SharedString>,
    pub missing: Vec<LocalRuleMissingEvidence>,
}

#[derive(Clone)]
pub struct LocalRuleEvaluationReportData {
    /// Actual current scan/generation label, not inferred from a UI selection.
    pub generation: SharedString,
    pub rows: Vec<LocalRuleEvaluationData>,
}

/// Actual evaluation of active rule revisions against the current scan.
/// Absence of a report is distinct from an evaluated empty set of rules.
pub fn local_rule_evaluation_panel(
    data: Option<&LocalRuleEvaluationReportData>,
    palette: Palette,
) -> Div {
    let panel = section("Результаты оценки локальных правил", palette)
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child(
            "Результаты относятся только к сохранённому отчёту и поколению правил, для которых выполнена оценка. Правила не создают новую область чтения, не повышают достоверность принадлежности и не разрешают системные действия.",
        )));
    let Some(data) = data else {
        return panel.child(
            TextStyle::Body.apply(
                div()
                    .whitespace_normal()
                    .child("Оценка для текущего отчёта не получена."),
            ),
        );
    };
    let panel = panel.child(fact("Привязка оценки", data.generation.clone(), palette));
    if data.rows.is_empty() {
        return panel.child(
            TextStyle::Body.apply(
                div()
                    .whitespace_normal()
                    .child("В этом отчёте нет записей оценки активных правил."),
            ),
        );
    }
    let panel = panel.children(data.rows.iter().take(LOCAL_RULE_LIST_LIMIT).map(|row| {
        let inconsistent = (row.status == LocalRuleEvaluationStatus::Matched
            && !row.missing.is_empty())
            || (row.status == LocalRuleEvaluationStatus::MissingEvidence && row.missing.is_empty());
        let matched = row.status == LocalRuleEvaluationStatus::Matched && !inconsistent;
        let (status_label, status_detail) = if inconsistent {
            (
                "Несогласованные сведения оценки",
                "Полученные признаки не подтверждают фактический результат правила.",
            )
        } else {
            (row.status.label(), row.status.detail())
        };
        let mut line = div()
            .min_w_0()
            .flex()
            .flex_col()
            .gap(Spacing::S4.px())
            .rounded(Radius::Small.px())
            .p(Spacing::S8.px())
            .bg(palette.color(C::SurfaceSubtle))
            .child(
                TextStyle::BodyEmphasis.apply(div().whitespace_normal().child(row.title.clone())),
            )
            .child(
                TextStyle::Caption.apply(
                    div()
                        .whitespace_normal()
                        .text_color(palette.color(C::TextSecondary))
                        .child(format!("Версия {}", row.revision)),
                ),
            )
            .child(
                TextStyle::BodyEmphasis.apply(
                    div()
                        .whitespace_normal()
                        .text_color(palette.color(if matched { C::Info } else { C::Warning }))
                        .child(status_label),
                ),
            )
            .child(TextStyle::Body.apply(div().whitespace_normal().child(status_detail)))
            .child(fact(
                if matched {
                    "Результат правила"
                } else {
                    "Эффект правила (не применён)"
                },
                row.effect.label(),
                palette,
            ));
        if let Some(object) = &row.object
            && matches!(
                row.status,
                LocalRuleEvaluationStatus::Matched | LocalRuleEvaluationStatus::MissingEvidence
            )
        {
            line = line.child(fact("Наблюдавшийся объект", object.clone(), palette));
        }
        line.children(row.missing.iter().take(3).map(|reason| {
            TextStyle::Caption.apply(
                div()
                    .whitespace_normal()
                    .text_color(palette.color(C::Warning))
                    .child(reason.label()),
            )
        }))
    }));
    if data.rows.len() > LOCAL_RULE_LIST_LIMIT {
        panel.child(notice(
            "Оценка отображена частично",
            format!(
                "Показано {} из {} записей.",
                LOCAL_RULE_LIST_LIMIT,
                data.rows.len()
            ),
            true,
            palette,
        ))
    } else {
        panel
    }
}
