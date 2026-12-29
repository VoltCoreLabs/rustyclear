//! Actual bounded durable journal worklist. No row implies a recovery action;
//! only the selected typed operation and linked manifest can be opened.
use super::{action, application_name, utc};
use crate::{
    app::{Command, Desktop, ListNext, ListOpen, ListPrevious},
    quarantine::QuarantinePage,
};
use gpui::{Context, Div, ElementId, div, prelude::*};
use rustyclear_domain::{
    ActualChange, KnownChange, QuarantineStatus, SkipReason, StepDisposition, StepKey,
};
use rustyclear_storage::{
    RecoveryArtifactEvidence as Artifact, RecoveryRestoreEvidence as Restore,
    RecoveryReviewReason as Reason, RecoverySourceEvidence as Source, RecoveryWorklistRow,
};
use rustyclear_ui::{
    components::{
        ButtonVariant,
        quarantine::{
            QuarantineManifestStatus, RecoveryArtifactEvidence, RecoveryFailureData,
            RecoveryJournalOutcome, RecoveryManifestData, RecoveryRecordedChange,
            RecoveryRestoreEvidence, RecoveryReviewReason, RecoverySkipReason,
            RecoverySourceEvidence, RecoveryWorklistDetailData, RecoveryWorklistRowData,
            recovery_worklist_detail_panel, recovery_worklist_page_notice, recovery_worklist_row,
            recovery_worklist_table,
        },
    },
    theme::{ColorRole, Palette, Spacing, TextStyle},
};

fn change(value: ActualChange) -> RecoveryRecordedChange {
    match value {
        ActualChange::Changed => RecoveryRecordedChange::Changed,
        ActualChange::Unchanged => RecoveryRecordedChange::Unchanged,
        ActualChange::Unknown => RecoveryRecordedChange::Unknown,
    }
}
fn recorded_outcome(
    disposition: Option<StepDisposition>,
) -> (
    RecoveryJournalOutcome,
    RecoveryRecordedChange,
    Option<RecoverySkipReason>,
) {
    use RecoveryJournalOutcome as J;
    use RecoveryRecordedChange as C;
    match disposition {
        None => (J::Missing, C::NotRecorded, None),
        Some(StepDisposition::Completed { change }) => (
            J::Completed,
            match change {
                KnownChange::Changed => C::Changed,
                KnownChange::Unchanged => C::Unchanged,
            },
            None,
        ),
        Some(StepDisposition::Skipped { reason }) => (
            J::Skipped,
            C::NotRecorded,
            Some(match reason {
                SkipReason::NotApplicable => RecoverySkipReason::NotApplicable,
                SkipReason::Protected => RecoverySkipReason::Protected,
                SkipReason::NotConfirmed => RecoverySkipReason::NotConfirmed,
                SkipReason::PreconditionsChanged => RecoverySkipReason::PreconditionsChanged,
                SkipReason::Cancelled => RecoverySkipReason::Cancelled,
            }),
        ),
        Some(StepDisposition::Failed { change: actual, .. }) => (J::Failed, change(actual), None),
        Some(StepDisposition::Cancelled { change: actual }) => (J::Cancelled, change(actual), None),
        Some(StepDisposition::RebootRequired { change: actual }) => {
            (J::RebootRequired, change(actual), None)
        }
        Some(StepDisposition::Uncertain { .. }) => (J::Uncertain, C::Unknown, None),
    }
}
fn manifest_status(status: QuarantineStatus) -> QuarantineManifestStatus {
    match status {
        QuarantineStatus::PendingVerification => QuarantineManifestStatus::PendingVerification,
        QuarantineStatus::Verified => QuarantineManifestStatus::Verified,
        QuarantineStatus::NeedsReconciliation => QuarantineManifestStatus::NeedsReconciliation,
        QuarantineStatus::Restored => QuarantineManifestStatus::Restored,
        QuarantineStatus::Purged => QuarantineManifestStatus::Purged,
    }
}
fn row_data(row: &RecoveryWorklistRow) -> RecoveryWorklistRowData {
    let key = row.intent.key;
    let (journal, change, skip_reason) =
        recorded_outcome(row.outcome.as_ref().map(|outcome| outcome.disposition));
    RecoveryWorklistRowData {
        key: ElementId::NamedInteger(
            format!("recovery-{}-{}", key.operation_id, key.attempt).into(),
            u64::from(key.step_index),
        ),
        application: application_name(&row.application_name).0,
        step: format!("Резервирование · индекс {}", key.step_index).into(),
        intent_at: utc(row.intent.recorded_at),
        legacy: row.legacy,
        journal,
        change,
        skip_reason,
        outcome_at: row.outcome.as_ref().map(|outcome| utc(outcome.recorded_at)),
        manifest: row.manifest.map(|manifest| RecoveryManifestData {
            revision: manifest.revision,
            status: manifest_status(manifest.status),
            receipt_recorded: manifest.receipt_recorded,
        }),
        restore: match row.restore {
            Restore::NotRecorded => RecoveryRestoreEvidence::NotRecorded,
            Restore::IntentWithoutOutcome => RecoveryRestoreEvidence::IntentWithoutOutcome,
            Restore::VerifiedSeparateFile => RecoveryRestoreEvidence::VerifiedSeparateFile,
            Restore::VerifiedSeparateRegistry => RecoveryRestoreEvidence::VerifiedSeparateRegistry,
            Restore::SkippedConflict => RecoveryRestoreEvidence::SkippedConflict,
            Restore::Uncertain => RecoveryRestoreEvidence::Uncertain,
        },
        artifact: match row.artifact {
            Artifact::NotChecked => RecoveryArtifactEvidence::NotChecked,
        },
        source: match row.source {
            Source::Unknown => RecoverySourceEvidence::Unknown,
        },
        reasons: row
            .reasons
            .iter()
            .map(|reason| match reason {
                Reason::LegacyJournal => RecoveryReviewReason::LegacyJournal,
                Reason::BackupOutcomeMissing => RecoveryReviewReason::BackupOutcomeMissing,
                Reason::BackupOutcomeRequiresReconciliation => {
                    RecoveryReviewReason::BackupOutcomeRequiresReconciliation
                }
                Reason::MissingManifestForPossibleCopy => {
                    RecoveryReviewReason::MissingManifestForPossibleCopy
                }
                Reason::ManifestReceiptMissing => RecoveryReviewReason::ManifestReceiptMissing,
                Reason::RecordedReconciliation => RecoveryReviewReason::RecordedReconciliation,
                Reason::RestoreOutcomeMissing => RecoveryReviewReason::RestoreOutcomeMissing,
                Reason::RestoreOutcomeUncertain => RecoveryReviewReason::RestoreOutcomeUncertain,
            })
            .collect(),
    }
}
fn detail_data(row: &RecoveryWorklistRow) -> RecoveryWorklistDetailData {
    RecoveryWorklistDetailData {
        row: row_data(row),
        application_provenance: application_name(&row.application_name).1,
        operation: row.intent.key.operation_id.to_string().into(),
        plan: row.plan_id.to_string().into(),
        plan_revision: row.plan_revision.get(),
        failure: row
            .outcome
            .as_ref()
            .and_then(|outcome| outcome.disposition.failure())
            .map(|failure| {
                let (kind, stage) = super::super::history::failure_labels(failure);
                RecoveryFailureData {
                    kind: kind.into(),
                    stage: stage.into(),
                    code: failure.code.map(|code| code.to_string().into()),
                }
            }),
    }
}
pub(super) fn list_screen(
    desktop: &Desktop,
    screen: Div,
    palette: Palette,
    cx: &Context<Desktop>,
) -> Div {
    let state = &desktop.quarantine;
    let generation = state.generation();
    let enabled = !state.busy();
    let ui = (palette, cx);
    let mut screen=screen
        .child(TextStyle::SectionTitle.apply(div().child("Список сверки журнала")))
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(ColorRole::TextSecondary)).child("Только записанные шаги резервирования. Исходные объекты и копии здесь не проверяются; отсутствие перечисленных пробелов не означает исправное состояние и не разрешает повтор шага.")))
        .child(div().flex().flex_wrap().gap(Spacing::S8.px())
            .child(action("recovery-back",if state.busy(){"Отменить запрос"}else{"К каталогу карантина"},ButtonVariant::Secondary,true,&desktop.quarantine_back_focus,if state.busy(){Command::QuarantineCancel(generation)}else{Command::QuarantineBack(generation)},ui))
            .child(action("recovery-refresh","Обновить с первой страницы",ButtonVariant::Secondary,enabled,&desktop.quarantine_refresh_focus,Command::QuarantineRefresh(generation),ui))
            .child(action("recovery-prev","Предыдущая страница",ButtonVariant::Secondary,enabled&&state.recovery.can_prev(),&desktop.quarantine_page_prev_focus,Command::QuarantineRecoveryMove(generation,false),ui))
            .child(action("recovery-next","Следующая страница",ButtonVariant::Secondary,enabled&&state.recovery.can_next(),&desktop.quarantine_page_next_focus,Command::QuarantineRecoveryMove(generation,true),ui)));
    let Some(page) = state.recovery.page.as_ref() else {
        return screen.child(
            TextStyle::Body.apply(
                div()
                    .whitespace_normal()
                    .child("Страница журнала ещё не получена."),
            ),
        );
    };
    screen = screen
        .child(
            TextStyle::Caption.apply(div().child(format!("Страница {}", state.recovery.number()))),
        )
        .child(recovery_worklist_page_notice(
            page.examined,
            page.rows.len(),
            page.next.is_some(),
            palette,
        ));
    if page.rows.is_empty() {
        return screen;
    }
    let table = recovery_worklist_table(
        page.rows.len(),
        state.recovery.scroll.clone(),
        state.recovery.horizontal.clone(),
        cx.processor(move |this, range: std::ops::Range<usize>, window, cx| {
            let state = &this.quarantine;
            if state.generation() != generation
                || !matches!(state.page, QuarantinePage::RecoveryList)
            {
                return Vec::new();
            }
            let Some(page) = state.recovery.page.as_ref() else {
                return Vec::new();
            };
            range
                .filter_map(|index| {
                    let row = page.rows.get(index)?;
                    let key = row.intent.key;
                    let selected = state.recovery.focused == Some(key);
                    let data = row_data(row);
                    let view = cx.weak_entity();
                    Some(recovery_worklist_row(
                        &data,
                        index,
                        selected && this.quarantine_list_focus.is_focused(window),
                        selected,
                        palette,
                        !state.busy(),
                        move |clicked, window, cx| {
                            if clicked == index
                                && let Some(view) = view.upgrade()
                            {
                                view.update(cx, |this, cx| {
                                    this.recovery_inspect(generation, key, window, cx)
                                });
                            }
                        },
                    ))
                })
                .collect()
        }),
        palette,
    );
    screen.child(
        div()
            .id("quarantine-recovery-list")
            .flex_1()
            .min_h_0()
            .min_w_0()
            .flex()
            .flex_col()
            .border_1()
            .border_color(palette.color(ColorRole::Border))
            .focus(move |style| style.border_color(palette.color(ColorRole::Focus)))
            .track_focus(&desktop.quarantine_list_focus)
            .tab_stop(enabled)
            .key_context("RustyClearRecoveryList")
            .on_action(cx.listener(|this, _: &ListNext, _, cx| {
                this.recovery_step(true, cx);
                cx.stop_propagation();
            }))
            .on_action(cx.listener(|this, _: &ListPrevious, _, cx| {
                this.recovery_step(false, cx);
                cx.stop_propagation();
            }))
            .on_action(cx.listener(|this, _: &ListOpen, window, cx| {
                this.recovery_open_focused(window, cx);
                cx.stop_propagation();
            }))
            .child(table),
    )
}
pub(super) fn selected_detail(
    desktop: &Desktop,
    key: StepKey,
    palette: Palette,
    cx: &Context<Desktop>,
) -> Div {
    let state = &desktop.quarantine;
    let generation = state.generation();
    let enabled = !state.busy();
    let Some(row) = state.recovery.row(key) else {
        return div().child("Выбранная строка больше недоступна. Обновите список сверки.");
    };
    let ui = (palette, cx);
    div()
        .flex()
        .flex_col()
        .gap(Spacing::S8.px())
        .child(recovery_worklist_detail_panel(&detail_data(row), palette))
        .child(
            div()
                .flex()
                .flex_wrap()
                .gap(Spacing::S8.px())
                .child(action(
                    "recovery-history",
                    "Открыть историю операции",
                    ButtonVariant::Secondary,
                    enabled,
                    &desktop.recovery_history_focus,
                    Command::QuarantineRecoveryHistory(generation, key),
                    ui,
                ))
                .when(row.manifest.is_some(), |this| {
                    this.child(action(
                        "recovery-manifest",
                        "Открыть связанный манифест",
                        ButtonVariant::Secondary,
                        enabled,
                        &desktop.recovery_manifest_focus,
                        Command::QuarantineRecoveryManifest(generation, key),
                        ui,
                    ))
                }),
        )
}
