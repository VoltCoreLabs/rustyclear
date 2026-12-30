mod package_removal;
mod standard;
use super::{banner, page_layout, page_title};
use crate::{
    app::{CloseDetails, Command, Desktop},
    history_state::HistoryRead,
    views::control,
};
use gpui::{Div, ElementId, FocusHandle, SharedString, Window, div, prelude::*};
use rustyclear_domain::{
    ActualChange, FailureKind, FailureStage, KnownChange, OperationAuditEntry, OperationAuditEvent,
    OperationFailure, OperationStatus, PlanAction, PlanMode, SkipReason, StepDisposition,
    StepOutcome,
};
use rustyclear_storage::{
    HistoryApplicationName, HistoryDetail, HistoryEntry, HistoryScope, HistoryStep,
};
use rustyclear_ui::{
    assets::IconName,
    components::{
        ButtonState, ButtonVariant, HistoryAuditData, HistoryCopyControl, HistoryDetailData,
        HistoryDetailState, HistoryErrorLocation, HistoryFailureData, HistoryOutcomeData,
        HistoryRowData, HistorySelectionRow, HistoryState, HistoryStepData, HistoryTone,
        HistoryTransitionData, button, history_detail_panel, history_panel_selectable,
    },
    theme::{ColorRole, Palette, Spacing, TextStyle},
};

pub(crate) fn history(desktop: &Desktop, palette: Palette, cx: &Context<Desktop>) -> Div {
    if desktop.history.detail_id.is_some() {
        return detail_screen(desktop, palette, cx);
    }
    let state = match &desktop.history.read {
        HistoryRead::Idle => {
            return page_layout()
                .child(page_title(
                    "История",
                    "Сохранённые операции; время в UTC.",
                    palette,
                ))
                .child(banner(
                    "Журнал не загружен",
                    "Нажмите «Обновить», чтобы прочитать сохранённые записи.",
                    IconName::Info,
                    ColorRole::Info,
                    ColorRole::InfoSoft,
                    palette,
                ))
                .child(refresh_button(desktop, palette, cx));
        }
        HistoryRead::Loading => HistoryState::Loading,
        HistoryRead::Ready => HistoryState::Ready,
        HistoryRead::Error(error) => HistoryState::Error(error),
    };
    let rows = desktop.history.page.as_ref().map_or_else(Vec::new, |page| {
        page.rows
            .iter()
            .zip(&desktop.history_row_focus)
            .map(|(entry, focus)| HistorySelectionRow {
                key: ElementId::Uuid(entry.operation_id.as_uuid()),
                data: history_row(entry),
                focus: focus.clone(),
            })
            .collect()
    });
    let mut page = page_layout().flex_1().min_h_0().child(
        div()
            .flex()
            .items_start()
            .justify_between()
            .gap(Spacing::S16.px())
            .child(page_title(
                "История",
                "Сохранённые операции. Время последнего изменения указано в UTC.",
                palette,
            ))
            .child(refresh_button(desktop, palette, cx).flex_shrink_0()),
    );
    page = page.child(pager(
        "Страница операций",
        desktop.history.page_number(),
        (
            "history-prev",
            &desktop.history_list_prev_focus,
            desktop.history.list_has_previous(),
            Command::HistoryListMove(desktop.history.generation(), false),
        ),
        (
            "history-next",
            &desktop.history_list_next_focus,
            desktop.history.list_has_next(),
            Command::HistoryListMove(desktop.history.generation(), true),
        ),
        palette,
        cx,
    ));
    if desktop.history.ready() && desktop.history.page_number() > 1 && rows.is_empty() {
        return page.child(banner("На этой странице нет записей", "Журнал мог измениться. Вернитесь на предыдущую страницу или обновите список, чтобы открыть последние записи.", IconName::Info, ColorRole::Info, ColorRole::InfoSoft, palette));
    }
    let ids = desktop.history.page.as_ref().map_or_else(Vec::new, |page| {
        page.rows
            .iter()
            .map(|row| row.operation_id)
            .collect::<Vec<_>>()
    });
    let generation = desktop.history.generation();
    let view = cx.weak_entity();
    page.child(history_panel_selectable(
        &rows,
        state,
        palette,
        &desktop.history_row_scroll,
        move |index, window, cx| {
            if let (Some(view), Some(id)) = (view.upgrade(), ids.get(index).copied()) {
                view.update(cx, |this, cx| {
                    this.open_history_detail(generation, index, id, window, cx)
                });
            }
        },
    ))
}

fn refresh_button(
    desktop: &Desktop,
    palette: Palette,
    cx: &Context<Desktop>,
) -> gpui::Stateful<Div> {
    let loading = desktop.history.loading();
    let button = button(
        "refresh-history",
        if matches!(desktop.history.read, HistoryRead::Error(_)) {
            "Повторить запрос"
        } else {
            "Обновить"
        },
        ButtonVariant::Primary,
        if loading {
            ButtonState::Loading
        } else {
            ButtonState::Enabled
        },
        palette,
    );
    if loading {
        button
            .track_focus(&desktop.history_refresh_focus)
            .tab_stop(true)
    } else {
        control(
            button,
            &desktop.history_refresh_focus,
            Command::HistoryRefresh(desktop.history.generation()),
            cx,
        )
    }
}

type PageControl<'a> = (&'static str, &'a FocusHandle, bool, Command);
fn pager(
    label: &'static str,
    number: u64,
    previous: PageControl<'_>,
    next: PageControl<'_>,
    palette: Palette,
    cx: &Context<Desktop>,
) -> Div {
    let nav = |item: PageControl<'_>, text| {
        let element = button(
            item.0,
            text,
            ButtonVariant::Secondary,
            if item.2 {
                ButtonState::Enabled
            } else {
                ButtonState::Disabled
            },
            palette,
        );
        if item.2 {
            control(element, item.1, item.3, cx)
        } else {
            element
        }
    };
    div()
        .flex()
        .flex_wrap()
        .items_center()
        .gap(Spacing::S8.px())
        .child(
            TextStyle::Caption.apply(
                div()
                    .text_color(palette.color(ColorRole::TextSecondary))
                    .child(format!("{label}: {number}")),
            ),
        )
        .child(nav(previous, "Предыдущая"))
        .child(nav(next, "Следующая"))
}

fn detail_screen(desktop: &Desktop, palette: Palette, cx: &Context<Desktop>) -> Div {
    let generation = desktop.history.generation();
    let operation = desktop.history.detail_id;
    let display = if desktop.history.ready() {
        desktop
            .history
            .detail
            .as_deref()
            .map(|detail| detail_data(detail, desktop))
    } else {
        None
    };
    let state = match &desktop.history.read {
        HistoryRead::Loading => HistoryDetailState::Loading,
        HistoryRead::Error(error) => HistoryDetailState::Error(error),
        _ => display.as_ref().map_or(
            HistoryDetailState::Error("Сведения операции не загружены."),
            HistoryDetailState::Ready,
        ),
    };
    let copy_view = cx.weak_entity();
    let mut page = page_layout()
        .key_context("RustyClearHistoryDetailPage")
        .on_action(cx.listener(|this, _: &CloseDetails, window, cx| {
            this.dispatch(Command::HistoryBack(this.history.generation()), window, cx);
            cx.stop_propagation();
        }))
        .child(
            div()
                .flex()
                .items_start()
                .justify_between()
                .gap(Spacing::S8.px())
                .child(page_title(
                    "Сведения операции",
                    "Только записи локального журнала; без повторного запуска.",
                    palette,
                ))
                .child(
                    div()
                        .flex()
                        .gap(Spacing::S8.px())
                        .child(control(
                            button(
                                "history-back",
                                "Назад",
                                ButtonVariant::Secondary,
                                ButtonState::Enabled,
                                palette,
                            ),
                            &desktop.history_back_focus,
                            Command::HistoryBack(generation),
                            cx,
                        ))
                        .child(refresh_button(desktop, palette, cx)),
                ),
        );
    if desktop.history.ready() {
        page = page
            .child(pager(
                "Страница шагов",
                desktop.history.step_number(),
                (
                    "history-step-prev",
                    &desktop.history_step_prev_focus,
                    desktop.history.step_has_previous(),
                    Command::HistoryStepMove(generation, false),
                ),
                (
                    "history-step-next",
                    &desktop.history_step_next_focus,
                    desktop.history.step_has_next(),
                    Command::HistoryStepMove(generation, true),
                ),
                palette,
                cx,
            ))
            .child(pager(
                "Страница событий",
                desktop.history.audit_number(),
                (
                    "history-audit-prev",
                    &desktop.history_audit_prev_focus,
                    desktop.history.audit_has_previous(),
                    Command::HistoryAuditMove(generation, false),
                ),
                (
                    "history-audit-next",
                    &desktop.history_audit_next_focus,
                    desktop.history.audit_has_next(),
                    Command::HistoryAuditMove(generation, true),
                ),
                palette,
                cx,
            ))
            .when_some(desktop.history.copy_feedback, |this, feedback| {
                this.child(TextStyle::Caption.apply(div().child(feedback)))
            });
    }
    page = page.child(history_detail_panel(
        state,
        palette,
        move |key, window: &mut Window, cx| {
            if let (Some(view), Some(id)) = (copy_view.upgrade(), operation) {
                view.update(cx, |this, cx| {
                    this.copy_history_code(generation, id, key, window, cx)
                });
            }
        },
    ));
    if desktop.history.ready()
        && let Some(attempt) = desktop
            .history
            .detail
            .as_deref()
            .and_then(|detail| detail.standard_attempt.as_ref())
        && Some(attempt.origin.key.operation_id) == operation
    {
        page = page.child(standard::panel(attempt, palette));
    }
    if desktop.history.ready()
        && let Some(detail) = desktop.history.detail.as_deref()
        && let Some(attempt) = detail.copy_attempt.as_ref()
    {
        let origin = &attempt.origin;
        let entry = &detail.entry;
        if Some(origin.key.operation_id) == operation
            && origin.key.operation_id == entry.operation_id
            && origin.target.application_id == entry.application_id
            && origin.plan_id == entry.plan_id
            && origin.plan_revision == entry.revision
            && entry.plan_mode == PlanMode::BackupOnly
            && entry.scope == HistoryScope::User
            && super::quarantine_copy::valid_attempt(attempt)
        {
            page = page.child(super::quarantine_copy::attempt_panel(attempt, palette));
        } else {
            page=page.child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(ColorRole::Warning)).child("Дополнительная запись копирования не согласована с текущей записью журнала.")));
        }
    }
    if desktop.history.ready()
        && let Some(detail) = desktop.history.detail.as_deref()
        && let Some(attempt) = detail.package_removal_attempt.as_ref()
    {
        let origin = &attempt.origin;
        let entry = &detail.entry;
        if Some(origin.key.operation_id) == operation
            && origin.key.operation_id == entry.operation_id
            && origin.application_id == entry.application_id
            && origin.plan_id == entry.plan_id
            && origin.plan_revision == entry.revision
            && entry.plan_mode == rustyclear_domain::PlanMode::Standard
            && entry.scope == rustyclear_storage::HistoryScope::User
            && origin.validate().is_ok()
            && attempt
                .observation
                .as_ref()
                .is_none_or(|value| value.validate().is_ok())
        {
            page = page.child(package_removal::panel(attempt, palette));
        } else {
            page = page.child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(ColorRole::Warning)).child("Дополнительная запись удаления пакета не согласована с текущей записью журнала.")));
        }
    }
    page.child(TextStyle::Caption.apply(div().text_color(palette.color(ColorRole::TextSecondary)).child("Экспорт отчётов будет отдельной функцией. Копирование доступно только для явно записанного числового кода ошибки. Журнал не запускает и не повторяет операции.")))
}

/// Registry/application labels are text only, not a path/command or authority.
fn safe_name(value: &str) -> String {
    let mut text:String=value.chars().take(1024).map(|c| if c.is_control()||matches!(c,'\u{061c}'|'\u{200e}'|'\u{200f}'|'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{206f}'){'\u{fffd}'}else{c}).collect();
    if value.chars().nth(1024).is_some() {
        text.push('…');
    }
    text
}
fn application_label(entry: &HistoryEntry) -> (String, &'static str) {
    match &entry.application_name {
        HistoryApplicationName::RecordedAtStart(name) => {
            (safe_name(name), "Имя записано при начале операции")
        }
        HistoryApplicationName::CurrentRegistration(name) => {
            (safe_name(name), "Текущее имя регистрации, не историческое")
        }
        HistoryApplicationName::Unavailable => (
            entry.application_id.to_string(),
            "Имя не сохранено; указан ID приложения",
        ),
    }
}
fn mode_label(mode: PlanMode) -> &'static str {
    match mode {
        PlanMode::DryRun => "Проверочный план (dry-run)",
        PlanMode::Standard => "Стандартный",
        PlanMode::Advanced => "Расширенный",
        PlanMode::Deep => "Глубокий",
        PlanMode::Forced => "Принудительный",
        PlanMode::BackupOnly => "Только резервное копирование",
    }
}
fn scope_label(scope: HistoryScope) -> &'static str {
    match scope {
        HistoryScope::Machine => "Компьютер",
        HistoryScope::User => "Пользователь (SID скрыт)",
        HistoryScope::Provisioned => "Будущие профили",
        HistoryScope::Unknown => "Неизвестна",
    }
}
fn status_fields(status: OperationStatus) -> (&'static str, HistoryTone, &'static str) {
    use OperationStatus as S;
    match status {
        S::Pending => ("Ожидание", HistoryTone::Neutral, "Итог пока не записан"),
        S::Preparing => ("Подготовка", HistoryTone::Info, "Итог пока не записан"),
        S::Scanning => ("Сканирование", HistoryTone::Info, "Итог пока не записан"),
        S::AwaitingConfirmation => (
            "Ожидает подтверждения",
            HistoryTone::Info,
            "Итог пока не записан",
        ),
        S::BackingUp => ("Резервирование", HistoryTone::Info, "Итог пока не записан"),
        S::Uninstalling => ("Удаление", HistoryTone::Info, "Итог пока не записан"),
        S::Cleaning => ("Очистка", HistoryTone::Info, "Итог пока не записан"),
        S::Verifying => ("Проверка", HistoryTone::Info, "Итог пока не записан"),
        S::Completed => ("Завершено", HistoryTone::Success, "Записано завершение"),
        S::PartiallyCompleted => (
            "Частично",
            HistoryTone::Warning,
            "Записано частичное завершение",
        ),
        S::Cancelled => ("Отменено", HistoryTone::Neutral, "Записана отмена"),
        S::Failed => ("Ошибка", HistoryTone::Danger, "Записана ошибка"),
        S::RebootRequired => (
            "Нужна перезагрузка",
            HistoryTone::Warning,
            "Требуется перезагрузка; итог не подтверждён",
        ),
    }
}
fn operation_result(entry: &HistoryEntry) -> String {
    let (_, _, result) = status_fields(entry.status);
    let mut result = result.to_owned();
    if entry.failure.is_none()
        && matches!(
            entry.status,
            OperationStatus::Failed
                | OperationStatus::PartiallyCompleted
                | OperationStatus::Cancelled
        )
    {
        result.push_str(". Причина на уровне операции не записана");
    }
    if entry.unresolved_steps != 0 {
        result.push_str(&format!(". Шагов для сверки: {}", entry.unresolved_steps));
    }
    result
}
fn history_row(entry: &HistoryEntry) -> HistoryRowData {
    let (status, tone, _) = status_fields(entry.status);
    let (name, provenance) = application_label(entry);
    HistoryRowData {
        when: utc_label(entry.updated_at.get()).into(),
        application: format!("{name} · {provenance}").into(),
        operation: format!(
            "{} · ревизия {}",
            mode_label(entry.plan_mode),
            entry.revision.get()
        )
        .into(),
        status: status.into(),
        result: operation_result(entry).into(),
        tone,
        requires_reconciliation: entry.unresolved_steps != 0,
    }
}
fn detail_data(detail: &HistoryDetail, desktop: &Desktop) -> HistoryDetailData {
    let entry = &detail.entry;
    let (name, provenance) = application_label(entry);
    let (status, tone, _) = status_fields(entry.status);
    HistoryDetailData {
        application: name.into(),
        application_provenance: provenance.into(),
        operation_id: entry.operation_id.to_string().into(),
        plan_id: entry.plan_id.to_string().into(),
        revision: entry.revision.get().to_string().into(),
        mode: mode_label(entry.plan_mode).into(),
        scope: scope_label(entry.scope).into(),
        created: utc_label(entry.created_at.get()).into(),
        updated: utc_label(entry.updated_at.get()).into(),
        status: status.into(),
        result: operation_result(entry).into(),
        tone,
        operation_failure: entry
            .failure
            .map(|failure| failure_data(failure, HistoryErrorLocation::Operation, desktop)),
        planned_steps: detail.planned_steps,
        recorded_steps: detail.recorded_steps,
        audit_events: detail.audit_events,
        legacy_phase_events: detail.legacy_phase_events,
        unresolved_steps: entry.unresolved_steps,
        steps: detail
            .steps
            .rows
            .iter()
            .map(|step| step_data(step, desktop))
            .collect(),
        audit: detail
            .audit
            .rows
            .iter()
            .map(|event| audit_data(event, desktop))
            .collect(),
        steps_has_more: detail.steps.next.is_some(),
        audit_has_more: detail.audit.next.is_some(),
    }
}
fn action_label(action: PlanAction) -> &'static str {
    match action {
        PlanAction::Review => "Предварительная проверка",
        PlanAction::CloseProcesses => "Закрытие процессов",
        PlanAction::Uninstall => "Штатное удаление",
        PlanAction::BackUp => "Резервирование",
        PlanAction::Clean => "Очистка",
        PlanAction::Verify => "Проверка результата",
    }
}
fn step_data(step: &HistoryStep, desktop: &Desktop) -> HistoryStepData {
    let index = step.intent.key.step_index;
    HistoryStepData {
        number: format!("{} (индекс {index})", index.saturating_add(1)).into(),
        action: action_label(step.action).into(),
        attempt: step.intent.key.attempt.get().to_string().into(),
        intent_at: utc_label(step.intent.recorded_at.get()).into(),
        outcome: step
            .outcome
            .as_ref()
            .map(|outcome| outcome_data(outcome, HistoryErrorLocation::Step(index), desktop)),
        requires_reconciliation: step.requires_reconciliation,
    }
}
fn actual_change(change: ActualChange) -> &'static str {
    match change {
        ActualChange::Changed => "Зафиксировано изменение",
        ActualChange::Unchanged => "Изменений не зафиксировано",
        ActualChange::Unknown => "Изменение неизвестно",
    }
}
fn skip_reason(reason: SkipReason) -> &'static str {
    match reason {
        SkipReason::NotApplicable => "Не применимо",
        SkipReason::Protected => "Защищено",
        SkipReason::NotConfirmed => "Не подтверждено",
        SkipReason::PreconditionsChanged => "Условия изменились",
        SkipReason::Cancelled => "Отмена",
    }
}
fn outcome_data(
    outcome: &StepOutcome,
    key: HistoryErrorLocation,
    desktop: &Desktop,
) -> HistoryOutcomeData {
    use StepDisposition as D;
    let (result, change, reason, tone) = match outcome.disposition {
        D::Completed { change } => (
            "Завершён",
            match change {
                KnownChange::Changed => "Зафиксировано изменение",
                KnownChange::Unchanged => "Изменений не зафиксировано",
            },
            None,
            HistoryTone::Success,
        ),
        D::Skipped { reason } => (
            "Пропущен",
            "Изменение не записано",
            Some(skip_reason(reason)),
            HistoryTone::Neutral,
        ),
        D::Failed { change, .. } => ("Ошибка", actual_change(change), None, HistoryTone::Danger),
        D::Cancelled { change } => ("Отменён", actual_change(change), None, HistoryTone::Warning),
        D::RebootRequired { change } => (
            "Нужна перезагрузка",
            actual_change(change),
            None,
            HistoryTone::Warning,
        ),
        D::Uncertain { .. } => (
            "Неопределённый результат",
            "Изменение неизвестно",
            None,
            HistoryTone::Warning,
        ),
    };
    HistoryOutcomeData {
        when: utc_label(outcome.recorded_at.get()).into(),
        result: result.into(),
        change: change.into(),
        reason: reason.map(Into::into),
        failure: outcome
            .disposition
            .failure()
            .map(|failure| failure_data(failure, key, desktop)),
        tone,
    }
}
fn audit_data(entry: &OperationAuditEntry, desktop: &Desktop) -> HistoryAuditData {
    let mut data = HistoryAuditData {
        sequence: entry.sequence.get().to_string().into(),
        when: utc_label(entry.recorded_at.get()).into(),
        event: "".into(),
        detail: "".into(),
        transition: None,
        failure: None,
        tone: HistoryTone::Neutral,
    };
    let key = HistoryErrorLocation::Audit(entry.sequence.get());
    match &entry.event {
        OperationAuditEvent::OperationStarted => {
            data.event = "Создана запись операции".into();
            data.detail =
                "Начало зафиксировано; системные изменения этим не подтверждаются.".into();
        }
        OperationAuditEvent::StepIntentRecorded(intent) => {
            data.event = "Записано намерение шага".into();
            data.detail = format!(
                "Индекс {} · попытка {}. Намерение не подтверждает выполнение.",
                intent.key.step_index,
                intent.key.attempt.get()
            )
            .into();
            data.tone = HistoryTone::Info;
        }
        OperationAuditEvent::StepOutcomeRecorded(outcome) => {
            let item = outcome_data(outcome, key, desktop);
            data.event = "Записан результат шага".into();
            data.detail = format!(
                "Индекс {} · попытка {} · {} · {}",
                outcome.key.step_index,
                outcome.key.attempt.get(),
                item.result,
                item.change
            )
            .into();
            if let Some(reason) = item.reason {
                data.detail = format!("{} · {}", data.detail, reason).into();
            }
            data.tone = item.tone;
            data.failure = item.failure;
        }
        OperationAuditEvent::PhaseTransition(transition) => {
            let (next, tone, _) = status_fields(transition.next);
            data.event = "Смена фазы".into();
            data.transition = Some(HistoryTransitionData {
                previous: status_fields(transition.previous).0.into(),
                next: next.into(),
            });
            data.detail = "Предыдущая и следующая фазы записаны в журнале.".into();
            data.tone = tone;
            data.failure = transition
                .failure
                .map(|failure| failure_data(failure, key, desktop));
        }
        OperationAuditEvent::LegacyPhaseTransition => {
            data.event = "Смена фазы (старая запись)".into();
            data.detail = "Предыдущая и следующая фазы не сохранены; неизвестны.".into();
            data.tone = HistoryTone::Warning;
        }
        OperationAuditEvent::LegacyStepOutcomeMissing { step_index } => {
            data.event = "Результат шага (старая запись)".into();
            data.detail = format!(
                "Индекс {step_index}. Содержимое результата не сохранено; изменение неизвестно."
            )
            .into();
            data.tone = HistoryTone::Warning;
        }
    }
    data
}
fn failure_data(
    failure: OperationFailure,
    key: HistoryErrorLocation,
    desktop: &Desktop,
) -> HistoryFailureData {
    let code: Option<SharedString> = failure.code.map(|code| code.to_string().into());
    let copy = code
        .as_ref()
        .and_then(|_| {
            desktop
                .history_copy_focus
                .iter()
                .find(|(location, _)| *location == key)
        })
        .map(|(_, focus)| HistoryCopyControl {
            key,
            focus: focus.clone(),
        });
    let (kind, stage) = failure_labels(failure);
    HistoryFailureData {
        kind: kind.into(),
        stage: stage.into(),
        code,
        copy,
    }
}

/// Shared typed, redacted failure labels for history and the recovery
/// worklist. Neither label decodes a native error payload or grants authority.
pub(super) fn failure_labels(failure: OperationFailure) -> (&'static str, &'static str) {
    let kind = match failure.kind {
        FailureKind::AccessDenied => "Отказано в доступе",
        FailureKind::NotFound => "Не найдено",
        FailureKind::IdentityChanged => "Идентичность изменилась",
        FailureKind::Protection => "Защищённый объект",
        FailureKind::Cancelled => "Отмена",
        FailureKind::Unsupported => "Не поддерживается",
        FailureKind::Native => "Нативная ошибка",
        FailureKind::Io => "Ошибка ввода-вывода",
        FailureKind::Validation => "Ошибка проверки",
        FailureKind::Unknown => "Неизвестная ошибка",
    };
    let stage = match failure.stage {
        FailureStage::Pending => "Ожидание",
        FailureStage::Preparing => "Подготовка",
        FailureStage::Scanning => "Сканирование",
        FailureStage::AwaitingConfirmation => "Ожидание подтверждения",
        FailureStage::BackingUp => "Резервирование",
        FailureStage::Uninstalling => "Удаление",
        FailureStage::Cleaning => "Очистка",
        FailureStage::Verifying => "Проверка",
        FailureStage::Recovery => "Восстановление",
    };
    (kind, stage)
}

/// Unix milliseconds to an unambiguous UTC calendar label, without probing OS
/// locale/timezone or pulling in another date/runtime dependency.
pub(super) fn utc_label(milliseconds: i64) -> String {
    let seconds = milliseconds.div_euclid(1_000);
    let day = seconds.div_euclid(86_400) + 719_468;
    let era = day.div_euclid(146_097);
    let doe = day - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let dom = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    let clock = seconds.rem_euclid(86_400);
    format!(
        "{dom:02}.{month:02}.{year} {:02}:{:02}:{:02}",
        clock / 3_600,
        clock / 60 % 60,
        clock % 60
    )
}

#[cfg(test)]
mod tests {
    use super::utc_label;

    #[test]
    fn displays_utc_epoch_and_leap_day() {
        assert_eq!(utc_label(0), "01.01.1970 00:00:00");
        assert_eq!(utc_label(1_709_210_096_000), "29.02.2024 12:34:56");
    }
}
