//! Actual local quarantine manifest catalogue and read-only receipt check.
//! Only a selected persisted detail may show a sanitized original locator;
//! neither that locator nor any contents are provided to native verification.
mod recovery;
use super::{history::utc_label, page_title, panel};
use crate::{
    app::{CloseDetails, Command, Desktop, ListNext, ListOpen, ListPrevious},
    evidence_scan::safe_display,
    quarantine::{CopyCheckMode, PolicyDraft, QUOTAS, QuarantinePage, RETENTIONS},
    views::control,
};
use gpui::{Context, Div, ElementId, FocusHandle, SharedString, Stateful, div, prelude::*};
use rustyclear_domain::{
    ObjectLocation, QuarantineArtifactObservation as Artifact, QuarantineEventKind as Event,
    QuarantineMetadataStatus as Metadata, QuarantinePayloadKind as Payload,
    QuarantineQuota as Quota, QuarantineRecoveryAssessment as Assessment,
    QuarantineRestoreCopyDisposition as CopyDisposition,
    QuarantineRestoreRegistryDisposition as RegistryDisposition, QuarantineRetention as Retention,
    QuarantineSourceDisposition as Source, QuarantineStatus as Status, RegistryHive,
    RegistryValueName, RegistryView, RestoreResult as Restore, TimestampMs, WindowsText,
};
use rustyclear_storage::{
    HistoryApplicationName, QuarantineCatalogPage, QuarantineDetail,
    QuarantineExpiryStatus as Expiry, QuarantineListEntry,
};
use rustyclear_ui::{
    components::{
        ButtonState, ButtonVariant, button,
        quarantine::{
            QuarantineArtifactStatus, QuarantineCheckData, QuarantineCheckMode,
            QuarantineCheckState, QuarantineDetailData, QuarantineEventData, QuarantineEventKind,
            QuarantineExpiryStatus, QuarantineFileLifecycleData, QuarantineManifestStatus,
            QuarantineMetadataStatus, QuarantinePayloadKind, QuarantinePolicyData, QuarantineQuota,
            QuarantineReceiptData, QuarantineRecoveryAssessment, QuarantineRegistryLifecycleData,
            QuarantineRestoreCopyDisposition, QuarantineRestoreCopyIntentData,
            QuarantineRestoreCopyOutcomeData, QuarantineRestoreRegistryDisposition,
            QuarantineRestoreRegistryIntentData, QuarantineRestoreRegistryOutcomeData,
            QuarantineRestoreResult, QuarantineRetention, QuarantineRowData,
            QuarantineSourceDisposition, quarantine_detail_panel, quarantine_policy_panel,
            quarantine_row, quarantine_table, quarantine_verify_consent_panel,
        },
    },
    theme::{ColorRole, Palette, Spacing, TextStyle},
};

fn utc(time: TimestampMs) -> SharedString {
    format!("{} UTC", utc_label(time.get())).into()
}
pub(super) fn retention(value: Retention) -> QuarantineRetention {
    match value {
        Retention::Days7 => QuarantineRetention::Days7,
        Retention::Days14 => QuarantineRetention::Days14,
        Retention::Days30 => QuarantineRetention::Days30,
        Retention::Days90 => QuarantineRetention::Days90,
        Retention::Forever => QuarantineRetention::Forever,
    }
}
pub(super) fn quota(value: Quota) -> QuarantineQuota {
    match value {
        Quota::MiB512 => QuarantineQuota::MiB512,
        Quota::GiB1 => QuarantineQuota::GiB1,
        Quota::GiB2 => QuarantineQuota::GiB2,
        Quota::GiB5 => QuarantineQuota::GiB5,
        Quota::GiB10 => QuarantineQuota::GiB10,
    }
}
fn retention_label(value: Retention) -> &'static str {
    match value {
        Retention::Days7 => "7 дней",
        Retention::Days14 => "14 дней",
        Retention::Days30 => "30 дней",
        Retention::Days90 => "90 дней",
        Retention::Forever => "Бессрочно",
    }
}
fn quota_label(value: Quota) -> &'static str {
    match value {
        Quota::MiB512 => "512 МиБ",
        Quota::GiB1 => "1 ГиБ",
        Quota::GiB2 => "2 ГиБ",
        Quota::GiB5 => "5 ГиБ",
        Quota::GiB10 => "10 ГиБ",
    }
}
fn application_name(value: &HistoryApplicationName) -> (SharedString, SharedString) {
    match value {
        HistoryApplicationName::RecordedAtStart(name) => (
            safe_display(name).into(),
            "Имя зафиксировано при начале операции".into(),
        ),
        HistoryApplicationName::CurrentRegistration(name) => (
            safe_display(name).into(),
            "Имя текущей локальной регистрации, не историческое имя".into(),
        ),
        HistoryApplicationName::Unavailable => (
            "Имя недоступно".into(),
            "Имя приложения не подтверждено".into(),
        ),
    }
}
fn row_data(entry: &QuarantineListEntry) -> QuarantineRowData {
    let record = &entry.record;
    QuarantineRowData {
        key: ElementId::Uuid(record.manifest.id.as_uuid()),
        title: format!("Запись {}", record.manifest.id).into(),
        application: application_name(&entry.application_name).0,
        kind: match record.manifest.kind {
            Payload::File => QuarantinePayloadKind::File,
            Payload::RegistryValue => QuarantinePayloadKind::RegistryValue,
        },
        status: match record.status {
            Status::PendingVerification => QuarantineManifestStatus::PendingVerification,
            Status::Verified => QuarantineManifestStatus::Verified,
            Status::NeedsReconciliation => QuarantineManifestStatus::NeedsReconciliation,
            Status::Restored => QuarantineManifestStatus::Restored,
            Status::Purged => QuarantineManifestStatus::Purged,
        },
        journal_unresolved: entry.journal_unresolved,
        restore_unresolved: entry.restore_unresolved,
        copy_disposition: entry
            .copy_disposition
            .map(super::quarantine_copy::disposition),
        expected_bytes: record.manifest.expected_bytes,
        recorded_bytes: record.receipt.as_ref().map(|receipt| receipt.bytes),
        created_at: utc(record.manifest.created_at),
        retention: retention(record.manifest.retention),
        expiry: match entry.expiry {
            Expiry::NotScheduled => QuarantineExpiryStatus::NotScheduled,
            Expiry::NotDue => QuarantineExpiryStatus::NotDue,
            Expiry::Due => QuarantineExpiryStatus::Due,
            Expiry::BlockedUnresolved => QuarantineExpiryStatus::BlockedUnresolved,
            Expiry::UnknownClock => QuarantineExpiryStatus::UnknownClock,
        },
        expires_at: entry.expires_at.map(utc),
    }
}
/// Historical manifest metadata only. Never display raw SID or a lossy/truncated
/// source locator as exact; no filesystem or registry read is performed.
fn original_label(location: &ObjectLocation) -> Option<SharedString> {
    let exact = |text: &WindowsText| {
        let text = String::from_utf16(text.as_wide()).ok()?;
        (safe_display(&text) == text && !text.to_ascii_lowercase().contains("s-1-")).then_some(text)
    };
    let value = match location {
        ObjectLocation::File { path, .. } => exact(path)?,
        ObjectLocation::RegistryValue {
            hive,
            view,
            key,
            value,
            value_type,
        } => {
            let hive = match hive {
                RegistryHive::Machine => "HKLM",
                RegistryHive::User(_) => "HKCU (пользователь записи; SID скрыт)",
            };
            let view = match view {
                RegistryView::View32 => "32-bit",
                RegistryView::View64 => "64-bit",
                RegistryView::Shared => "Shared",
            };
            let name = match value {
                RegistryValueName::Default => "Безымянное (по умолчанию)".into(),
                RegistryValueName::Named(name) => format!("Именованное: {}", exact(name)?),
            };
            format!(
                r"{hive} [{view}]\{} · {name} · тип {value_type}",
                exact(key)?
            )
        }
        _ => return None,
    };
    (safe_display(&value) == value).then(|| value.into())
}
fn detail_data(detail: &QuarantineDetail) -> QuarantineDetailData {
    let record = &detail.entry.record;
    QuarantineDetailData {
        row: row_data(&detail.entry),
        revision: record.revision,
        updated_at: utc(record.updated_at),
        operation: format!(
            "Операция {} · индекс шага {} · версия плана {}",
            record.manifest.step.operation_id,
            record.manifest.step.step_index,
            record.manifest.plan_revision.get()
        )
        .into(),
        application_provenance: application_name(&detail.entry.application_name).1,
        // A C private registry fixture and an E actual BackupOnly attempt
        // withhold the original locator outside the explicit source consent.
        // Legacy A/B historical sanitized selected locations stay unchanged.
        original_location: if detail.registry_lifecycle.is_some() || detail.copy_attempt.is_some() {
            None
        } else {
            original_label(&record.manifest.original.location)
        },
        receipt: record
            .receipt
            .as_ref()
            .map(|receipt| QuarantineReceiptData {
                bytes: receipt.bytes,
                verified_at: utc(receipt.verified_at),
                metadata: match receipt.metadata {
                    Metadata::PreservedSupportedSubset => {
                        QuarantineMetadataStatus::PreservedSupportedSubset
                    }
                    Metadata::Partial => QuarantineMetadataStatus::Partial,
                    Metadata::Unavailable => QuarantineMetadataStatus::Unavailable,
                    Metadata::NotApplicable => QuarantineMetadataStatus::NotApplicable,
                },
            }),
        source: match record.source {
            Source::NotAttempted => QuarantineSourceDisposition::NotAttempted,
            Source::Unknown => QuarantineSourceDisposition::Unknown,
            Source::Retained => QuarantineSourceDisposition::Retained,
            Source::Removed => QuarantineSourceDisposition::Removed,
        },
        restore_result: match record.restore_result {
            Restore::NotAttempted => QuarantineRestoreResult::NotAttempted,
            Restore::Completed => QuarantineRestoreResult::Completed,
            Restore::PartiallyCompleted => QuarantineRestoreResult::PartiallyCompleted,
            Restore::Failed => QuarantineRestoreResult::Failed,
        },
        copy_attempt_recorded: detail.copy_attempt.is_some(),
        // E uses the same durable source-sample storage as B, but is not
        // B's isolated fixture. The dedicated attempt and receipt below
        // describe the actual E lifecycle without an invented restore.
        file_lifecycle: detail
            .file_lifecycle
            .as_ref()
            .filter(|_| detail.copy_attempt.is_none())
            .map(|lifecycle| QuarantineFileLifecycleData {
                source_bytes: lifecycle.source.bytes,
                source_observed_at: utc(lifecycle.source.observed_at),
                source_recorded_at: utc(lifecycle.source_recorded_at),
                restore_intent: lifecycle.restore_intent.as_ref().map(|intent| {
                    QuarantineRestoreCopyIntentData {
                        recorded_at: utc(intent.recorded_at),
                    }
                }),
                restore_outcome: lifecycle.restore_outcome.as_ref().map(|outcome| {
                    QuarantineRestoreCopyOutcomeData {
                        recorded_at: utc(outcome.recorded_at),
                        disposition: match &outcome.disposition {
                            CopyDisposition::VerifiedNewCopy {
                                bytes, verified_at, ..
                            } => QuarantineRestoreCopyDisposition::VerifiedNewCopy {
                                bytes: *bytes,
                                verified_at: utc(*verified_at),
                            },
                            CopyDisposition::SkippedConflict => {
                                QuarantineRestoreCopyDisposition::SkippedConflict
                            }
                            CopyDisposition::Uncertain => {
                                QuarantineRestoreCopyDisposition::Uncertain
                            }
                        },
                    }
                }),
            }),
        registry_lifecycle: detail.registry_lifecycle.as_ref().map(|lifecycle| {
            QuarantineRegistryLifecycleData {
                source_value_type: lifecycle.source.value_type,
                source_bytes: lifecycle.source.bytes,
                source_observed_at: utc(lifecycle.source.observed_at),
                source_recorded_at: utc(lifecycle.source_recorded_at),
                restore_intent: lifecycle.restore_intent.as_ref().map(|intent| {
                    QuarantineRestoreRegistryIntentData {
                        recorded_at: utc(intent.recorded_at),
                    }
                }),
                restore_outcome: lifecycle.restore_outcome.as_ref().map(|outcome| {
                    QuarantineRestoreRegistryOutcomeData {
                        recorded_at: utc(outcome.recorded_at),
                        disposition: match &outcome.disposition {
                            RegistryDisposition::VerifiedNewValue {
                                value_type,
                                bytes,
                                verified_at,
                                ..
                            } => QuarantineRestoreRegistryDisposition::VerifiedNewValue {
                                value_type: *value_type,
                                bytes: *bytes,
                                verified_at: utc(*verified_at),
                            },
                            RegistryDisposition::SkippedConflict => {
                                QuarantineRestoreRegistryDisposition::SkippedConflict
                            }
                            RegistryDisposition::Uncertain => {
                                QuarantineRestoreRegistryDisposition::Uncertain
                            }
                        },
                    }
                }),
            }
        }),
        events: detail
            .events
            .iter()
            .map(|event| QuarantineEventData {
                revision: event.revision,
                at: utc(event.at),
                kind: match event.kind {
                    Event::IntentRecorded => QuarantineEventKind::IntentRecorded,
                    Event::ReceiptRecorded => QuarantineEventKind::ReceiptRecorded,
                    Event::NeedsReconciliation => QuarantineEventKind::NeedsReconciliation,
                },
            })
            .collect(),
    }
}
fn policy_data(page: &QuarantineCatalogPage) -> QuarantinePolicyData {
    let settings = page.settings;
    let accounting = page.accounting;
    QuarantinePolicyData {
        revision: settings.revision,
        retention: retention(settings.retention),
        quota: quota(settings.quota),
        items: accounting.items,
        pending: accounting.pending,
        verified: accounting.verified,
        needs_reconciliation: accounting.needs_reconciliation,
        reserved_bytes: accounting.reserved_bytes,
        recorded_backup_bytes: accounting.recorded_backup_bytes,
    }
}
fn ui_mode(mode: CopyCheckMode) -> QuarantineCheckMode {
    match mode {
        CopyCheckMode::InspectMetadata => QuarantineCheckMode::InspectMetadata,
        CopyCheckMode::VerifyBytes => QuarantineCheckMode::VerifyBytes,
    }
}
fn check_data(
    detail: &QuarantineDetail,
    mode: CopyCheckMode,
    artifact: Artifact,
    checked_at: Option<TimestampMs>,
) -> QuarantineCheckData {
    QuarantineCheckData {
        mode: ui_mode(mode),
        assessment: match detail.entry.record.assess_artifact(Some(artifact)) {
            Assessment::NoReceiptRecorded => QuarantineRecoveryAssessment::NoReceiptRecorded,
            Assessment::RecordedReceiptNotChecked => {
                QuarantineRecoveryAssessment::RecordedReceiptNotChecked
            }
            Assessment::PayloadPresentUnverified => {
                QuarantineRecoveryAssessment::PayloadPresentUnverified
            }
            Assessment::RecordedBytesMatched => QuarantineRecoveryAssessment::RecordedBytesMatched,
            Assessment::BackupMissingOrChanged => {
                QuarantineRecoveryAssessment::BackupMissingOrChanged
            }
            Assessment::Unavailable => QuarantineRecoveryAssessment::Unavailable,
            Assessment::Historical => QuarantineRecoveryAssessment::Historical,
        },
        vault: None,
        artifact: Some(match artifact {
            Artifact::PresentUnverified => QuarantineArtifactStatus::PresentUnverified,
            Artifact::BytesMatched => QuarantineArtifactStatus::BytesMatched,
            Artifact::Absent => QuarantineArtifactStatus::Absent,
            Artifact::IdentityMismatch => QuarantineArtifactStatus::IdentityMismatch,
            Artifact::MetadataMismatch => QuarantineArtifactStatus::MetadataMismatch,
            Artifact::DigestMismatch => QuarantineArtifactStatus::DigestMismatch,
            Artifact::UnsafeOrUnavailable => QuarantineArtifactStatus::UnsafeOrUnavailable,
            Artifact::Cancelled => QuarantineArtifactStatus::Cancelled,
            Artifact::Unsupported => QuarantineArtifactStatus::Unsupported,
            Artifact::Limit => QuarantineArtifactStatus::Limit,
        }),
        checked_at: checked_at.map(utc),
    }
}
fn action(
    id: &'static str,
    label: impl Into<SharedString>,
    variant: ButtonVariant,
    enabled: bool,
    focus: &FocusHandle,
    command: Command,
    ui: (Palette, &Context<Desktop>),
) -> Stateful<Div> {
    let (palette, cx) = ui;
    let element = button(
        id,
        label,
        variant,
        if enabled {
            ButtonState::Enabled
        } else {
            ButtonState::Disabled
        },
        palette,
    );
    if enabled {
        control(element, focus, command, cx)
    } else {
        element
    }
}

pub(crate) fn quarantine(desktop: &Desktop, palette: Palette, cx: &Context<Desktop>) -> Div {
    let state = &desktop.quarantine;
    let generation = state.generation();
    let enabled = !state.busy();
    let native = enabled && desktop.native_scan_available();
    let ui = (palette, cx);
    let mut screen=div().key_context("RustyClearQuarantine").flex().flex_col().flex_1().min_h_0().min_w_0().gap(Spacing::S8.px())
        .on_action(cx.listener(|this,_:&CloseDetails,window,cx|{
            let generation=this.quarantine.generation();
            let command=if this.quarantine.busy(){Command::QuarantineCancel(generation)}else{Command::QuarantineBack(generation)};
            this.dispatch(command,window,cx);cx.stop_propagation();
        }))
        .child(page_title("Карантин","Локальный журнал резервных копий и проверка сохранённых квитанций.",palette))
        .when_some(state.error.as_ref(),|this,error|this.child(TextStyle::Body.apply(div().whitespace_normal().text_color(palette.color(ColorRole::Warning)).child(error.clone()))))
        .when_some(state.notice.as_ref(),|this,notice|this.child(TextStyle::Caption.apply(div().whitespace_normal().child(notice.clone()))))
        .when(state.busy(),|this|this.child(TextStyle::Caption.apply(div().whitespace_normal().child(
            if state.cancel_requested(){"Запрос отменён; ждём завершения текущего вызова. Поздний результат не будет показан."}
            else if state.writing(){"Подтверждённое сохранение будущих настроек передано базе. Оно может завершиться после выхода; файлы не удаляются."}
            else{state.pending_label().unwrap_or("Выполняется локальный запрос.")}
        ))));
    if matches!(state.page, QuarantinePage::RecoveryList) {
        return recovery::list_screen(desktop, screen, palette, cx);
    }
    if matches!(state.page, QuarantinePage::Catalog) {
        screen = screen.child(
            div()
                .flex()
                .flex_wrap()
                .gap(Spacing::S8.px())
                .child(action(
                    "quarantine-refresh",
                    "Обновить каталог",
                    ButtonVariant::Secondary,
                    enabled,
                    &desktop.quarantine_refresh_focus,
                    Command::QuarantineRefresh(generation),
                    ui,
                ))
                .child(action(
                    "quarantine-recovery",
                    "Список сверки журнала",
                    ButtonVariant::Secondary,
                    enabled,
                    &desktop.quarantine_gap_focus,
                    Command::QuarantineShowRecovery(generation),
                    ui,
                ))
                .child(action(
                    "quarantine-policy",
                    "Политика хранения",
                    ButtonVariant::Secondary,
                    enabled && state.catalog.is_some(),
                    &desktop.quarantine_policy_focus,
                    Command::QuarantineEditPolicy(generation),
                    ui,
                ))
                .child(action(
                    "quarantine-prev",
                    "Предыдущая страница",
                    ButtonVariant::Secondary,
                    enabled && state.can_prev(),
                    &desktop.quarantine_page_prev_focus,
                    Command::QuarantinePageMove(generation, false),
                    ui,
                ))
                .child(action(
                    "quarantine-next",
                    "Следующая страница",
                    ButtonVariant::Secondary,
                    enabled && state.can_next(),
                    &desktop.quarantine_page_next_focus,
                    Command::QuarantinePageMove(generation, true),
                    ui,
                )),
        );
        if state.busy() && !state.cancel_requested() {
            screen = screen.child(action(
                "quarantine-cancel-list",
                "Отменить запрос",
                ButtonVariant::Secondary,
                true,
                &desktop.quarantine_back_focus,
                Command::QuarantineCancel(generation),
                ui,
            ));
        }
        let Some(catalog) = state.catalog.as_ref() else {
            return screen.child(TextStyle::Body.apply(
                div().child("Локальный каталог ещё не получен. Хранилище копий не проверялось."),
            ));
        };
        let accounting = catalog.accounting;
        screen=screen
            .child(TextStyle::Body.apply(div().whitespace_normal().child(format!("По локальному манифесту: {} записей · {} ожидают квитанцию · {} с сохранённой проверкой · {} требуют сверки. Зарезервировано {} байт; записано в квитанциях {} байт. Это учёт, не измерение файлов на диске.",accounting.items,accounting.pending,accounting.verified,accounting.needs_reconciliation,accounting.reserved_bytes,accounting.recorded_backup_bytes))))
            .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(ColorRole::TextSecondary)).child(format!("Будущие настройки: {} · {}. Сроки в таблице по последнему чтению БД; истечение срока не запускает удаление. Показано записей на странице: {}.",retention_label(catalog.settings.retention),quota_label(catalog.settings.quota),catalog.rows.len()))))
            .child(TextStyle::Caption.apply(div().whitespace_normal().child(format!("Ограниченная выборка шагов без манифеста: проверено {}, получено {} строк{}. Отдельный список сверки читает фактические шаги резервирования по страницам.",catalog.gaps.examined,catalog.gaps.rows.len(),if catalog.gaps.truncated{" (выборка ограничена)"}else{""}))));
        if catalog.rows.is_empty() {
            return screen.child(TextStyle::Body.apply(div().whitespace_normal().child(if catalog.accounting.items==0{"В локальном каталоге нет манифестов карантина. Это не проверка содержимого хранилища и не доказательство отсутствия незавершённых записей журнала."}else{"На этой странице нет записей. Обновите каталог или вернитесь к предыдущей странице."})));
        }
        let table = quarantine_table(
            catalog.rows.len(),
            state.scroll.clone(),
            state.horizontal.clone(),
            cx.processor(move |this, range: std::ops::Range<usize>, window, cx| {
                let state = &this.quarantine;
                if state.generation() != generation
                    || !matches!(state.page, QuarantinePage::Catalog)
                {
                    return Vec::new();
                }
                let Some(catalog) = state.catalog.as_ref() else {
                    return Vec::new();
                };
                range
                    .filter_map(|index| {
                        let entry = catalog.rows.get(index)?;
                        let stamp = state.stamp_at(index)?;
                        let selected = state.selected == Some(stamp.id);
                        let data = row_data(entry);
                        let view = cx.weak_entity();
                        Some(quarantine_row(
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
                                        this.quarantine_inspect(generation, stamp, window, cx)
                                    });
                                }
                            },
                        ))
                    })
                    .collect()
            }),
            palette,
        );
        return screen.child(
            div()
                .id("quarantine-list-focus")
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
                .key_context("RustyClearQuarantineList")
                .on_action(cx.listener(|this, _: &ListNext, _, cx| {
                    this.quarantine_step(true, cx);
                    cx.stop_propagation();
                }))
                .on_action(cx.listener(|this, _: &ListPrevious, _, cx| {
                    this.quarantine_step(false, cx);
                    cx.stop_propagation();
                }))
                .on_action(cx.listener(|this, _: &ListOpen, window, cx| {
                    this.quarantine_inspect_focused(window, cx);
                    cx.stop_propagation();
                }))
                .child(table),
        );
    }
    screen = screen.child(action(
        "quarantine-back",
        if state.busy() {
            "Отменить запрос"
        } else if matches!(state.page, QuarantinePage::RecoveryDetail(_)) {
            "К списку сверки"
        } else {
            "Назад"
        },
        ButtonVariant::Secondary,
        true,
        &desktop.quarantine_back_focus,
        if state.busy() {
            Command::QuarantineCancel(generation)
        } else {
            Command::QuarantineBack(generation)
        },
        ui,
    ));
    let body = match state.page {
        QuarantinePage::Detail(stamp) => {
            if let Some(detail) = state.detail.as_ref() {
                let data = detail_data(detail);
                let check = state
                    .observation
                    .zip(state.observation_mode)
                    .map(|(artifact, mode)| check_data(detail, mode, artifact, state.checked_at));
                panel(palette).child(quarantine_detail_panel(&data,check.as_ref().map_or(QuarantineCheckState::NotRequested,QuarantineCheckState::Ready),palette))
                    .when(detail.copy_attempt.is_some(), |this| this.child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(ColorRole::TextSecondary)).child("Исходный путь этой записи BackupOnly не отображается вне согласования выбранного объекта."))))
                    .when_some(detail.copy_attempt.as_ref(), |this, attempt| {
                        let record=&detail.entry.record;
                        let manifest=&record.manifest;
                        let origin=&attempt.origin;
                        if manifest.id==stamp.id && record.revision==stamp.revision
                            && origin.manifest_id==manifest.id && origin.key==manifest.step
                            && origin.plan_id==manifest.plan_id && origin.plan_revision==manifest.plan_revision
                            && origin.target.application_id==manifest.application_id
                            && origin.target.object_id==manifest.original.id
                            && origin.expected_bytes==manifest.expected_bytes
                            && origin.settings.retention==manifest.retention
                            && manifest.kind==Payload::File
                            && matches!(&manifest.scope,rustyclear_domain::ApplicationScope::User(_))
                            && super::quarantine_copy::valid_attempt(attempt)
                        { this.child(super::quarantine_copy::attempt_panel(attempt,palette)) }
                        else { this.child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(ColorRole::Warning)).child("Дополнительная запись копирования не согласована с текущим манифестом."))) }
                    })
                    .child(div().flex().flex_wrap().gap(Spacing::S8.px())
                        .child(action("quarantine-inspect-review","Проверить наличие и метаданные копии",ButtonVariant::Secondary,native&&state.can_verify(stamp),&desktop.quarantine_inspect_focus,Command::QuarantineReviewVerify(generation,stamp,CopyCheckMode::InspectMetadata),ui))
                        .child(action("quarantine-verify-review","Проверить байты копии",ButtonVariant::Primary,native&&state.can_verify(stamp),&desktop.quarantine_verify_focus,Command::QuarantineReviewVerify(generation,stamp,CopyCheckMode::VerifyBytes),ui)))
                    .when(!state.can_verify(stamp),|this|this.child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(ColorRole::TextSecondary)).child("Нет допустимой существующей квитанции для проверки копии. Хранилище не будет сканироваться и отсутствующая запись не создаётся."))))
            } else {
                panel(palette).child("Сведения о выбранном манифесте ещё не получены.")
            }
        }
        QuarantinePage::Consent(stamp, mode) => {
            if let Some(detail) = state.detail.as_ref().filter(|detail| {
                detail.entry.record.manifest.id == stamp.id
                    && detail.entry.record.revision == stamp.revision
            }) && let Some(receipt) = detail.entry.record.receipt.as_ref()
            {
                // Intentionally no original locator in this confirmation panel.
                panel(palette)
                    .child(TextStyle::BodyEmphasis.apply(div().child(format!("Запись {} · версия {} · квитанция от {}",stamp.id,stamp.revision,utc(receipt.verified_at)))))
                    .child(quarantine_verify_consent_panel(ui_mode(mode),receipt.bytes,palette))
                    .child(TextStyle::Body.apply(div().whitespace_normal().child(match mode{
                        CopyCheckMode::InspectMetadata=>format!("Будут проверены только наличие и физические метаданные точной сохранённой копии по квитанции (учтённый размер {} байт): проверка текущего владельца и ACL, физической привязки, размера и метки изменения. Байты содержимого не читаются, контрольная сумма содержимого не вычисляется и не сверяется. Совпадение метаданных не подтверждает совпадение байтов. Исходный объект не открывается; манифест не меняется. Отдельная полная проверка байтов требует отдельного согласия.",receipt.bytes),
                        CopyCheckMode::VerifyBytes=>format!("Будет прочитано полностью только {} байт ранее учтённой копии для сравнения контрольной суммы (предельный размер 512 МиБ). Содержимое и контрольная сумма не показываются и не записываются повторно; исходный объект не открывается. Проверка не создаёт резервную копию, не разрешает восстановление или удаление и не меняет манифест. До 30 секунд кооперативно; отдельный системный вызов может длиться дольше.",receipt.bytes),
                    })))
                    .child(action("quarantine-verify-start",match mode{CopyCheckMode::InspectMetadata=>"Начать проверку метаданных копии",CopyCheckMode::VerifyBytes=>"Начать проверку байтов копии"},ButtonVariant::Primary,native&&state.can_verify(stamp),&desktop.quarantine_verify_focus,Command::QuarantineStartVerify(generation,stamp,mode),ui))
            } else {
                panel(palette).child("Точная квитанция больше недоступна: обновите каталог.")
            }
        }
        QuarantinePage::Policy(draft) => {
            policy_screen(desktop, draft, generation, enabled, palette, cx)
        }
        QuarantinePage::RecoveryDetail(key) => recovery::selected_detail(desktop, key, palette, cx),
        QuarantinePage::RecoveryList => div(),
        QuarantinePage::Catalog => div(),
    };
    screen.child(
        div()
            .id("quarantine-detail-scroll")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .child(body),
    )
}
fn policy_screen(
    desktop: &Desktop,
    draft: PolicyDraft,
    generation: u64,
    enabled: bool,
    palette: Palette,
    cx: &Context<Desktop>,
) -> Div {
    let Some(catalog) = desktop.quarantine.catalog.as_ref() else {
        return panel(palette).child("Сохранённые настройки не получены.");
    };
    let ui = (palette, cx);
    let ret_ids = [
        "quarantine-retention7",
        "quarantine-retention14",
        "quarantine-retention30",
        "quarantine-retention90",
        "quarantine-retention-forever",
    ];
    let quota_ids = [
        "quarantine-quota512",
        "quarantine-quota1",
        "quarantine-quota2",
        "quarantine-quota5",
        "quarantine-quota10",
    ];
    panel(palette)
        .child(quarantine_policy_panel(&policy_data(catalog),palette))
        .child(TextStyle::SectionTitle.apply(div().child("Новые настройки только для будущих копий")))
        .child(div().flex().flex_wrap().gap(Spacing::S8.px()).children(RETENTIONS.into_iter().zip(&desktop.quarantine_retention_focus).enumerate().map(|(index,(value,focus))|action(ret_ids[index],retention_label(value),if draft.retention==value{ButtonVariant::Primary}else{ButtonVariant::Secondary},enabled,focus,Command::QuarantineRetention(generation,value),ui))))
        .child(div().flex().flex_wrap().gap(Spacing::S8.px()).children(QUOTAS.into_iter().zip(&desktop.quarantine_quota_focus).enumerate().map(|(index,(value,focus))|action(quota_ids[index],quota_label(value),if draft.quota==value{ButtonVariant::Primary}else{ButtonVariant::Secondary},enabled,focus,Command::QuarantineQuota(generation,value),ui))))
        .child(TextStyle::BodyEmphasis.apply(div().whitespace_normal().child(format!("Выбранный вариант: {} · {}. {}",retention_label(draft.retention),quota_label(draft.quota),if desktop.quarantine.policy_changed(){"Изменения ещё не сохранены."}else{"Совпадает с сохранёнными настройками."}))))
        .when(draft.quota.bytes()<catalog.accounting.reserved_bytes,|this|this.child(TextStyle::Body.apply(div().whitespace_normal().text_color(palette.color(ColorRole::Warning)).child("Выбранная квота ниже уже учтённых резервов. Существующие копии и резервы не удаляются и не вытесняются автоматически."))))
        .child(TextStyle::Body.apply(div().whitespace_normal().child("Изменения не пересчитывают сроки существующих манифестов. Здесь нет автоматической очистки, удаления просроченных копий или переноса хранилища.")))
        .child(action("quarantine-save-policy","Сохранить будущие настройки",ButtonVariant::Primary,enabled&&desktop.quarantine.policy_changed(),&desktop.quarantine_save_focus,Command::QuarantineSavePolicy(generation),ui))
}
