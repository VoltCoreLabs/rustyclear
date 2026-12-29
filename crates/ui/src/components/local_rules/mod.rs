//! Local, versioned review-only rules. This reusable presentation never
//! expands a path, parses a command, evaluates authority or mutates a rule.
//! The owning screen binds actual immutable definitions and reviewed actions.

mod evaluation;
mod review;
mod table;

pub use evaluation::{
    LocalRuleEvaluationData, LocalRuleEvaluationReportData, LocalRuleEvaluationStatus,
    LocalRuleMissingEvidence, local_rule_evaluation_panel,
};
pub use review::{local_rule_history_panel, local_rule_review_panel};
pub use table::{local_rule_row, local_rules_table};

use gpui::{Div, ElementId, ParentElement, SharedString, Styled, div};

use crate::{
    assets::{IconName, IconSize, icon},
    theme::{ColorRole as C, Palette, Radius, Spacing, TextStyle},
};

pub const LOCAL_RULE_LIST_LIMIT: usize = 128;
pub const LOCAL_RULE_REVISION_LIMIT: usize = 32;
pub const LOCAL_RULE_CHANGE_PAGE_LIMIT: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalRuleEffect {
    Exclude,
    RequireReview,
}

impl LocalRuleEffect {
    const fn label(self) -> &'static str {
        match self {
            Self::Exclude => "Исключение",
            Self::RequireReview => "Ручная проверка",
        }
    }

    const fn detail(self) -> &'static str {
        match self {
            Self::Exclude => {
                "При точном совпадении помечает объект для исключения из дальнейшего рассмотрения. Сведения об объекте сохраняются; удаление не выполняется."
            }
            Self::RequireReview => {
                "При точном совпадении добавляет требование ручной проверки, а не повышает доказанность принадлежности или разрешает действия."
            }
        }
    }
}

#[derive(Clone, Copy)]
pub struct LocalRuleRequirementsData {
    pub complete_source: bool,
    pub single_link: bool,
    pub no_other_observed_owner: bool,
}

/// An actual immutable anchor projection, never editable and never a general
/// location/command. Only already observed permitted file or registry metadata.
#[derive(Clone)]
pub struct LocalRuleAnchorData {
    pub application: SharedString,
    pub scope: SharedString,
    pub kind: SharedString,
    pub location: SharedString,
    pub proof: SharedString,
    pub captured: SharedString,
}

#[derive(Clone)]
pub struct LocalRuleRevisionData {
    pub revision: u32,
    pub effect: LocalRuleEffect,
    pub created_at: SharedString,
    pub anchor: LocalRuleAnchorData,
    pub requirements: LocalRuleRequirementsData,
}

#[derive(Clone)]
pub struct LocalRuleRowData {
    /// Stable rule identifier independent of path or other external data.
    pub key: ElementId,
    pub title: SharedString,
    pub effect: LocalRuleEffect,
    pub latest_revision: u32,
    pub active_revision: Option<u32>,
    pub active_effect: Option<LocalRuleEffect>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalRuleChangeKind {
    Created,
    Revised,
    Activated,
    RolledBack,
    Deactivated,
}

impl LocalRuleChangeKind {
    const fn label(self) -> &'static str {
        match self {
            Self::Created => "Создано",
            Self::Revised => "Записана новая версия",
            Self::Activated => "Активировано",
            Self::RolledBack => "Возврат к предыдущей версии",
            Self::Deactivated => "Деактивировано",
        }
    }
}

#[derive(Clone)]
pub struct LocalRuleChangeData {
    pub kind: LocalRuleChangeKind,
    pub when: SharedString,
    pub revision: u32,
    pub prior_active: Option<u32>,
    pub new_active: Option<u32>,
}

fn notice(
    title: &'static str,
    detail: impl Into<SharedString>,
    warning: bool,
    palette: Palette,
) -> Div {
    let (symbol, fg, bg) = if warning {
        (IconName::Warning, C::Warning, C::WarningSoft)
    } else {
        (IconName::Info, C::Info, C::InfoSoft)
    };
    div()
        .min_w_0()
        .flex()
        .items_start()
        .gap(Spacing::S8.px())
        .rounded(Radius::Panel.px())
        .p(Spacing::S12.px())
        .bg(palette.color(bg))
        .child(icon(symbol, IconSize::Toolbar, palette.color(fg)))
        .child(
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .flex_col()
                .gap(Spacing::S4.px())
                .child(TextStyle::BodyEmphasis.apply(div().whitespace_normal().child(title)))
                .child(TextStyle::Body.apply(div().whitespace_normal().child(detail.into()))),
        )
}

fn section(label: &'static str, palette: Palette) -> Div {
    div()
        .min_w_0()
        .flex()
        .flex_col()
        .gap(Spacing::S8.px())
        .p(Spacing::S12.px())
        .rounded(Radius::Panel.px())
        .bg(palette.color(C::Surface))
        .border_1()
        .border_color(palette.color(C::Border))
        .child(TextStyle::SectionTitle.apply(div().whitespace_normal().child(label)))
}

fn fact(label: &'static str, value: impl Into<SharedString>, palette: Palette) -> Div {
    div()
        .min_w_0()
        .flex()
        .flex_col()
        .gap(Spacing::S4.px())
        .child(
            TextStyle::Caption.apply(
                div()
                    .text_color(palette.color(C::TextSecondary))
                    .whitespace_normal()
                    .child(label),
            ),
        )
        .child(TextStyle::Body.apply(div().whitespace_normal().child(value.into())))
}
