//! Read-only dry-run review. All facts and decisions come from the owning
//! screen's typed security report; this component grants no execution authority.

pub mod standard_uninstall;
pub mod uninstall_preflight;

use gpui::{Div, ParentElement, SharedString, Styled, div};

use crate::{
    assets::{IconName, IconSize, icon},
    theme::{ColorRole as C, Palette, Radius, Spacing, TextStyle},
};

pub const PLAN_REVIEW_ITEM_LIMIT: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanReviewOutcome {
    ReviewOnly,
    Blocked,
    NeedsEvidence,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanReviewComparison {
    Matched,
    NotAvailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanReviewTone {
    Neutral,
    Info,
    Warning,
    Danger,
}

#[derive(Clone)]
pub struct PlanReviewIdentity {
    pub id: SharedString,
    pub revision: SharedString,
    pub valid_until: SharedString,
}

#[derive(Clone)]
pub struct PlanReviewReason {
    pub title: SharedString,
    pub detail: SharedString,
    pub tone: PlanReviewTone,
}

/// The status is an actual report projection, not a progress animation.
/// In particular, a planned review step must not be called verified.
#[derive(Clone)]
pub struct PlanReviewStep {
    pub label: SharedString,
    pub status: SharedString,
    pub detail: SharedString,
}

#[derive(Clone)]
pub struct PlanReviewData {
    pub application: SharedString,
    pub scope: SharedString,
    pub observed_at: SharedString,
    pub evaluated_at: SharedString,
    pub plan: Option<PlanReviewIdentity>,
    pub comparison: PlanReviewComparison,
    pub outcome: PlanReviewOutcome,
    pub reasons: Vec<PlanReviewReason>,
    pub steps: Vec<PlanReviewStep>,
    pub remaining_preconditions: Vec<SharedString>,
}

#[derive(Clone, Copy)]
pub enum PlanReviewState<'a> {
    Loading { application: &'a str },
    Ready(&'a PlanReviewData),
    Error { detail: &'a str },
    Invalidated { detail: &'a str },
}

/// Display only. The owner provides real navigation, refresh and focus
/// behavior; no confirmation, uninstall, cleanup or system action lives here.
pub fn plan_review_panel(state: PlanReviewState<'_>, palette: Palette) -> Div {
    let panel = div()
        .flex()
        .flex_col()
        .gap(Spacing::S16.px())
        .p(Spacing::S16.px())
        .rounded(Radius::Panel.px())
        .border_1()
        .border_color(palette.color(C::Border))
        .bg(palette.color(C::Surface))
        .child(notice(
            "Только предварительная проверка",
            "Windows и данные приложений не изменяются. Предпросмотр не разрешает удаление.",
            PlanReviewTone::Info,
            palette,
        ));

    match state {
        PlanReviewState::Loading { application } => panel
            .child(
                TextStyle::SectionTitle
                    .apply(div().whitespace_normal().child(application.to_owned())),
            )
            .child(notice(
                "Проверяем доступные сведения",
                "Формируем отчёт. Результат проверки ещё не получен.",
                PlanReviewTone::Neutral,
                palette,
            )),
        PlanReviewState::Error { detail } => panel.child(notice(
            "Не удалось выполнить предварительную проверку",
            detail.to_owned(),
            PlanReviewTone::Danger,
            palette,
        )),
        PlanReviewState::Invalidated { detail } => panel.child(notice(
            "Предпросмотр устарел",
            detail.to_owned(),
            PlanReviewTone::Warning,
            palette,
        )),
        PlanReviewState::Ready(report) => panel.child(report_body(report, palette)),
    }
}

fn report_body(report: &PlanReviewData, palette: Palette) -> Div {
    let (title, detail, tone) = match report.outcome {
        PlanReviewOutcome::ReviewOnly => (
            "Доступен только просмотр",
            "Получен предварительный отчёт. Это не подтверждение безопасности удаления.",
            PlanReviewTone::Info,
        ),
        PlanReviewOutcome::Blocked => (
            "Действия заблокированы",
            "См. причины ниже. Доступа к исполнению операций нет.",
            PlanReviewTone::Danger,
        ),
        PlanReviewOutcome::NeedsEvidence => (
            "Не хватает подтверждений",
            "Необходимые для дальнейших действий сведения не подтверждены.",
            PlanReviewTone::Warning,
        ),
    };
    let mut body = div()
        .flex()
        .flex_col()
        .gap(Spacing::S16.px())
        .child(
            TextStyle::PageTitle.apply(div().whitespace_normal().child(report.application.clone())),
        )
        .child(notice(title, detail, tone, palette))
        .child(
            section("Сведения о проверке", palette)
                .child(fact("Область", &report.scope, palette))
                .child(fact("Данные получены", &report.observed_at, palette))
                .child(fact("Отчёт сформирован", &report.evaluated_at, palette)),
        );

    body = if let Some(plan) = &report.plan {
        body.child(
            section("Черновик плана (dry-run)", palette)
                .child(fact("ID плана", &plan.id, palette))
                .child(fact("Ревизия", &plan.revision, palette))
                .child(fact("Срок актуальности", &plan.valid_until, palette)),
        )
    } else {
        body.child(notice(
            "План не создан",
            "В отчёте нет сформированного черновика плана.",
            PlanReviewTone::Warning,
            palette,
        ))
    };

    let comparison = match report.comparison {
        PlanReviewComparison::Matched => notice(
            "Локальная запись совпадает",
            "Проверено совпадение сохранённого черновика и его контекста. Это не подпись, не подтверждение доверия и не разрешение действия.",
            PlanReviewTone::Info,
            palette,
        ),
        PlanReviewComparison::NotAvailable => notice(
            "Сравнение локальной записи недоступно",
            "Совпадение сохранённого черновика и его контекста не подтверждено.",
            PlanReviewTone::Warning,
            palette,
        ),
    };
    body
        .child(comparison)
        .child(reasons(report, palette))
        .child(preconditions(report, palette))
        .child(steps(report, palette))
        .child(notice(
            "Поиск остатков не выполнялся",
            "Число и размер объектов не определены. Карантин, очистка и удаление в этом режиме недоступны.",
            PlanReviewTone::Info,
            palette,
        ))
}

fn section(label: &'static str, palette: Palette) -> Div {
    div()
        .flex()
        .flex_col()
        .gap(Spacing::S8.px())
        .p(Spacing::S12.px())
        .rounded(Radius::Panel.px())
        .border_1()
        .border_color(palette.color(C::Border))
        .child(TextStyle::SectionTitle.apply(div().whitespace_normal().child(label)))
}

fn fact(label: &'static str, value: &SharedString, palette: Palette) -> Div {
    div()
        .flex()
        .flex_col()
        .gap(Spacing::S4.px())
        .child(
            TextStyle::Caption.apply(
                div()
                    .whitespace_normal()
                    .text_color(palette.color(C::TextSecondary))
                    .child(label),
            ),
        )
        .child(TextStyle::Body.apply(div().whitespace_normal().child(value.clone())))
}

fn reasons(report: &PlanReviewData, palette: Palette) -> Div {
    let block = section("Причины и ограничения", palette);
    if report.reasons.is_empty() {
        return block.child(notice(
            "Причины не предоставлены",
            "Отсутствие причин в отчёте не подтверждает возможность исполнения.",
            PlanReviewTone::Warning,
            palette,
        ));
    }
    block
        .children(
            report
                .reasons
                .iter()
                .take(PLAN_REVIEW_ITEM_LIMIT)
                .map(|reason| {
                    notice(
                        reason.title.clone(),
                        reason.detail.clone(),
                        reason.tone,
                        palette,
                    )
                }),
        )
        .child(truncation(report.reasons.len(), palette))
}

fn preconditions(report: &PlanReviewData, palette: Palette) -> Div {
    let block = section("Неподтверждённые предусловия", palette);
    if report.remaining_preconditions.is_empty() {
        return block.child(TextStyle::Body.apply(
            div()
                .text_color(palette.color(C::TextSecondary))
                .whitespace_normal()
                .child("Отчёт не перечисляет дополнительных предусловий. Это не разрешение на исполнение."),
        ));
    }
    block
        .children(
            report
                .remaining_preconditions
                .iter()
                .take(PLAN_REVIEW_ITEM_LIMIT)
                .map(|condition| {
                    div()
                        .flex()
                        .items_start()
                        .gap(Spacing::S8.px())
                        .child(icon(
                            IconName::Warning,
                            IconSize::Small,
                            palette.color(C::Warning),
                        ))
                        .child(
                            TextStyle::Body.apply(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .whitespace_normal()
                                    .child(condition.clone()),
                            ),
                        )
                }),
        )
        .child(truncation(report.remaining_preconditions.len(), palette))
}

fn steps(report: &PlanReviewData, palette: Palette) -> Div {
    let block = section("Шаги предварительного плана", palette);
    if report.steps.is_empty() {
        return block.child(
            TextStyle::Body.apply(
                div()
                    .text_color(palette.color(C::TextSecondary))
                    .whitespace_normal()
                    .child("Шаги плана не сформированы."),
            ),
        );
    }
    block
        .children(
            report
                .steps
                .iter()
                .take(PLAN_REVIEW_ITEM_LIMIT)
                .map(|step| {
                    div()
                        .flex()
                        .flex_col()
                        .gap(Spacing::S4.px())
                        .p(Spacing::S8.px())
                        .rounded(Radius::Small.px())
                        .bg(palette.color(C::SurfaceSubtle))
                        .child(
                            TextStyle::BodyEmphasis
                                .apply(div().whitespace_normal().child(step.label.clone())),
                        )
                        .child(
                            TextStyle::Caption.apply(
                                div()
                                    .whitespace_normal()
                                    .text_color(palette.color(C::TextSecondary))
                                    .child(step.status.clone()),
                            ),
                        )
                        .child(
                            TextStyle::Body
                                .apply(div().whitespace_normal().child(step.detail.clone())),
                        )
                }),
        )
        .child(truncation(report.steps.len(), palette))
}

fn truncation(count: usize, palette: Palette) -> Div {
    let mut element = div();
    if count > PLAN_REVIEW_ITEM_LIMIT {
        element = element.child(notice(
            "Отчёт отображён частично",
            format!("Показано {} из {count} записей.", PLAN_REVIEW_ITEM_LIMIT),
            PlanReviewTone::Warning,
            palette,
        ));
    }
    element
}

fn notice(
    title: impl Into<SharedString>,
    detail: impl Into<SharedString>,
    tone: PlanReviewTone,
    palette: Palette,
) -> Div {
    let (symbol, foreground, background) = match tone {
        PlanReviewTone::Neutral => (IconName::Info, C::TextSecondary, C::SurfaceSubtle),
        PlanReviewTone::Info => (IconName::Info, C::Info, C::InfoSoft),
        PlanReviewTone::Warning => (IconName::Warning, C::Warning, C::WarningSoft),
        PlanReviewTone::Danger => (IconName::Warning, C::Danger, C::DangerSoft),
    };
    div()
        .flex()
        .items_start()
        .gap(Spacing::S12.px())
        .p(Spacing::S12.px())
        .rounded(Radius::Panel.px())
        .bg(palette.color(background))
        .child(icon(symbol, IconSize::Toolbar, palette.color(foreground)))
        .child(
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .flex_col()
                .gap(Spacing::S4.px())
                .child(TextStyle::BodyEmphasis.apply(div().whitespace_normal().child(title.into())))
                .child(TextStyle::Body.apply(div().whitespace_normal().child(detail.into()))),
        )
}
