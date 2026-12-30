//! Read-only review screen. All outcomes and conditions originate from the
//! typed security report; no execute/confirm button or fabricated object list.
mod provider;
mod standard;
use super::{history::utc_label, page_title, programs::visual_text};
use crate::{
    app::{CloseDetails, Command, Desktop},
    inventory::query::scope_label,
    review::{ReviewContent, ReviewSession},
    views::control,
};
use gpui::{Div, Window, div, prelude::*};
use rustyclear_domain::{PlanAction, Precondition};
use rustyclear_engine::review::{DryRunReview, PolicyStatus, ReviewComparison, ReviewDisposition};
use rustyclear_ui::{
    components::{
        ButtonState, ButtonVariant, button,
        plan_review::{
            PlanReviewComparison, PlanReviewData, PlanReviewIdentity, PlanReviewOutcome,
            PlanReviewReason, PlanReviewState, PlanReviewStep, PlanReviewTone, plan_review_panel,
        },
    },
    theme::{Palette, Spacing},
};

pub(super) fn review_screen(desktop: &Desktop, palette: Palette, cx: &Context<Desktop>) -> Div {
    let Some(session) = &desktop.review.active else {
        return div();
    };
    if desktop.standard.visible() {
        return standard::screen(desktop, session, palette, cx);
    }
    if session.provider.visible() {
        return provider::screen(desktop, session, palette, cx);
    }
    let recheck = !desktop.manual_capture.active()
        && !desktop.review.loading()
        && !session.provider.busy()
        && !desktop.standard.busy()
        && !desktop.review.invalidated()
        && desktop.inventory.review_target().is_some_and(|target| {
            desktop.review.eligible(&target) && desktop.review.current(Some(&target))
        });
    let actions = div()
        .flex()
        .flex_wrap()
        .gap(Spacing::S8.px())
        .items_center()
        .child(control(
            button(
                "review-back",
                if desktop.manual_capture.active() {
                    "К снимкам"
                } else {
                    "Назад"
                },
                ButtonVariant::Secondary,
                ButtonState::Enabled,
                palette,
            ),
            &desktop.review_back_focus,
            Command::CloseReview,
            cx,
        ))
        .when(
            desktop.evidence_binding().is_some()
                && !session.provider.busy()
                && !desktop.standard.busy(),
            |this| {
                this.child(control(
                    button(
                        "review-evidence",
                        if desktop.manual_capture.active() {
                            "Область ручного снимка"
                        } else {
                            "Связанные объекты"
                        },
                        ButtonVariant::Secondary,
                        ButtonState::Enabled,
                        palette,
                    ),
                    &desktop.evidence_open_focus,
                    Command::OpenEvidence(session.sequence),
                    cx,
                ))
            },
        )
        .when_some(
            desktop
                .provider_target()
                .filter(|_| !session.provider.busy() && !desktop.standard.busy()),
            |this, target| {
                this.child(control(
                    button(
                        "review-provider",
                        "Проверить поставщик удаления",
                        ButtonVariant::Secondary,
                        ButtonState::Enabled,
                        palette,
                    ),
                    &desktop.provider_open_focus,
                    Command::OpenProvider(session.sequence, target),
                    cx,
                ))
            },
        )
        .when(recheck, |this| {
            this.child(control(
                button(
                    "review-recheck",
                    "Повторить проверку",
                    ButtonVariant::Primary,
                    ButtonState::Enabled,
                    palette,
                ),
                &desktop.review_recheck_focus,
                Command::RecheckReview,
                cx,
            ))
        });
    let application = visual_text(&session.target.name);
    let projected = match &session.content {
        ReviewContent::Ready(report) => Some(project(session, report)),
        _ => None,
    };
    let state = match &session.content {
        ReviewContent::Loading => PlanReviewState::Loading {
            application: &application,
        },
        ReviewContent::Ready(_) => match projected.as_ref() {
            Some(data) => PlanReviewState::Ready(data),
            None => PlanReviewState::Error {
                detail: "Результат предварительной проверки недоступен.",
            },
        },
        ReviewContent::Error(detail) => PlanReviewState::Error { detail },
        ReviewContent::Invalidated(detail) => PlanReviewState::Invalidated { detail },
    };
    div()
        .key_context("RustyClearPrograms")
        .flex()
        .flex_col()
        .flex_1()
        .min_h_0()
        .gap(Spacing::S12.px())
        .on_action(
            cx.listener(|this, _: &CloseDetails, window: &mut Window, cx| {
                this.dispatch(Command::CloseReview, window, cx);
                cx.stop_propagation();
            }),
        )
        .child(
            div()
                .flex()
                .items_start()
                .justify_between()
                .gap(Spacing::S8.px())
                .child(page_title(
                    "Предварительная проверка",
                    "Dry-run: проверка локальных данных без изменения Windows.",
                    palette,
                ))
                .child(actions),
        )
        .child(
            div()
                .id("review-scroll")
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .when(desktop.standard.busy(),|this|this.child(div().whitespace_normal().child("Отмена проверки образа ещё завершается; новые проверки не запускаются.")))
                .when(session.provider.busy(),|this|this.child(gpui::div().whitespace_normal().child("Отмена запроса поставщика ещё завершается; новые проверки не запускаются.")))
                .when(matches!(session.content,ReviewContent::Ready(_)) && desktop.provider_target().is_none()&&!session.provider.busy(),|this|this.child(gpui::div().whitespace_normal().child("Проверка поставщика недоступна: требуется точный текущий первичный MSI либо принятый связанный граф для ARP и допустимая область.")))
                .child(plan_review_panel(state, palette)),
        )
}

fn project(session: &ReviewSession, report: &DryRunReview) -> PlanReviewData {
    let plan = &report.plan;
    PlanReviewData {
        application: visual_text(&session.target.name).into(),
        scope: scope_label(plan.scope()).into(),
        observed_at: format!("{} UTC", utc_label(report.observed_at.get())).into(),
        evaluated_at: format!("{} UTC", utc_label(report.evaluated_at.get())).into(),
        plan: Some(PlanReviewIdentity {
            id: plan.id().to_string().into(),
            revision: plan.revision().get().to_string().into(),
            valid_until: format!("{} UTC", utc_label(plan.expires_at().get())).into(),
        }),
        outcome: match report.disposition {
            ReviewDisposition::ReviewOnly => PlanReviewOutcome::ReviewOnly,
            ReviewDisposition::Blocked => PlanReviewOutcome::Blocked,
            ReviewDisposition::NeedsEvidence => PlanReviewOutcome::NeedsEvidence,
        },
        comparison: match report.comparison {
            ReviewComparison::Matched => PlanReviewComparison::Matched,
            ReviewComparison::NotAvailable => PlanReviewComparison::NotAvailable,
        },
        reasons: report
            .checks
            .iter()
            .map(|check| PlanReviewReason {
                title: format!("{} · {}", check.kind.label(), check.status.label()).into(),
                detail: check.reason.label().into(),
                tone: match check.status {
                    PolicyStatus::LocalRecordConfirmed => PlanReviewTone::Info,
                    PolicyStatus::Blocked => PlanReviewTone::Danger,
                    PolicyStatus::NotEvaluated => PlanReviewTone::Warning,
                },
            })
            .collect(),
        steps: plan
            .steps()
            .iter()
            .map(|step| PlanReviewStep {
                label: format!(
                    "{}. {}",
                    step.index + 1,
                    match step.action {
                        PlanAction::Review => "Рассмотрение сведений",
                        PlanAction::Verify => "Проверка условий",
                        _ => "Неподдерживаемый шаг",
                    }
                )
                .into(),
                status: "Запланирован · не выполнялся".into(),
                detail: "Цель: выбранное приложение. Системные изменения не разрешены.".into(),
            })
            .collect(),
        remaining_preconditions: report
            .remaining_preconditions
            .iter()
            .map(|condition| precondition_label(*condition).into())
            .collect(),
    }
}

fn precondition_label(condition: Precondition) -> &'static str {
    match condition {
        Precondition::ScopeVerified => "Проверить фактическую область и пользователя",
        Precondition::IdentityRevalidated => "Повторно проверить физическую идентичность",
        Precondition::OwnershipExclusive => "Доказать исключительную принадлежность объектов",
        Precondition::ProtectionChecked => "Проверить защиту объектов",
        Precondition::BackupVerified => "Подтвердить резервирование",
        Precondition::ConfirmationBoundToRevision => {
            "Получить отдельное подтверждение конкретной версии плана"
        }
    }
}
