use gpui::{Div, ParentElement, SharedString, Styled, div};
use unicode_segmentation::UnicodeSegmentation;

use crate::theme::{ColorRole as C, Palette, Radius, Spacing, TextStyle};

use super::{
    QUARANTINE_EVENT_LIMIT, QuarantineCheckState, QuarantineDetailData, QuarantineManifestStatus,
    QuarantinePayloadKind, byte_label, fact,
    lifecycle::file_lifecycle_panel,
    notice,
    registry_lifecycle::registry_lifecycle_panel,
    section,
    verification::{check_panel, current_bytes_matched},
};

/// Actual recorded facts and separate ephemeral copy observation. No action
/// control, original read or state upgrade is possible from this component.
pub fn quarantine_detail_panel(
    data: &QuarantineDetailData,
    check: QuarantineCheckState<'_>,
    palette: Palette,
) -> Div {
    let row = &data.row;
    let mut recorded = section("Манифест и записанные сведения", palette)
        .child(notice(
            "Локальная запись не доказывает наличие копии сейчас",
            "Манифест, квитанция и история описывают записанные ранее события. Наличие текущей копии, состояние исходного объекта и возможность восстановления — отдельные вопросы.",
            false,
            palette,
        ))
        .child(fact("Запись", row.title.clone(), palette))
        .child(fact("Приложение", row.application.clone(), palette))
        .child(fact("Источник сведений о приложении", data.application_provenance.clone(), palette))
        .child(fact("Операция по журналу", data.operation.clone(), palette))
        .child(fact("Тип полезной нагрузки", row.kind.label(), palette))
        .child(fact("Статус по журналу", row.presentation_status(), palette))
        .child(fact("Ревизия записи", data.revision.to_string(), palette))
        .child(fact("Создано", row.created_at.clone(), palette))
        .child(fact("Обновлено в манифесте", data.updated_at.clone(), palette))
        .child(fact("Ожидаемый объём по манифесту", byte_label(row.expected_bytes),palette));
    if row.known_no_new_copy() {
        recorded = recorded.child(notice(
            "Известный итог без создания новой копии",
            "Квитанция не записана, резерв по учёту сохраняется. Отсутствие квитанции при этом записанном результате не означает активное ожидание проверки. Если журнал требует сверки, это указано отдельно. Наличие иных объектов хранилища и исходного файла не устанавливается.",
            false,palette,
        ));
    }
    if row.journal_unresolved {
        recorded = recorded.child(notice(
            "Журнал требует сверки",
            "Связанный шаг резервирования остаётся нерешённым. Даже записанная квитанция или текущая сверка байтов не подтверждает завершение этого шага, состояние исходного объекта или освобождение резерва.",
            true,
            palette,
        ));
    }
    if row.restore_unresolved {
        recorded = recorded.child(notice(
            "Шаг отдельной копии требует сверки",
            "Записанное намерение создать отдельную копию ещё не имеет подтверждённого результата. Это отдельное нерешённое состояние, не завершение резервирования или восстановление исходного объекта. Автоматического повтора, очистки или освобождения резерва нет.",
            true,
            palette,
        ));
    }
    recorded = if data.copy_attempt_recorded {
        recorded.child(fact(
            "Исходное расположение по манифесту",
            "Не отображается для записи отдельного резервного копирования",
            palette,
        ))
    } else if data.registry_lifecycle.is_some() {
        recorded.child(fact(
            "Исходное расположение по манифесту",
            "Не отображается для изолированной записи реестра",
            palette,
        ))
    } else {
        match &data.original_location {
            Some(location) => recorded.child(original_location(location, palette)),
            None => recorded.child(fact(
                "Исходное расположение по манифесту",
                "Не отображается или недоступно",
                palette,
            )),
        }
    };
    recorded = recorded
        .child(fact("Изменение исходного объекта по журналу", data.source.label(),palette))
        .child(fact("Текущее состояние исходного объекта", "Неизвестно; исходный объект не проверяется",palette))
        .child(fact("Восстановление по журналу", data.restore_result.label(),palette))
        .child(fact("Срок записи", row.retention.label(),palette))
        .child(fact("Дата наступления срока", row.expires_at.clone().unwrap_or_else(|| "Не указана".into()),palette))
        .child(fact("Отметка срока", row.presentation_expiry(),palette))
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child(
            "Наступление срока не является разрешением на удаление. Нерешённые записи не очищаются автоматически; изменение будущих настроек не меняет срок существующей записи.",
        )));
    div()
        .min_w_0()
        .flex()
        .flex_col()
        .gap(Spacing::S12.px())
        .child(recorded)
        .child(receipt_panel(data, palette))
        .child(if data.copy_attempt_recorded {
            div()
        } else {
            match row.kind {
                QuarantinePayloadKind::File => {
                    file_lifecycle_panel(data.file_lifecycle.as_ref(), row.kind, palette)
                }
                QuarantinePayloadKind::RegistryValue => {
                    registry_lifecycle_panel(data.registry_lifecycle.as_ref(), palette)
                }
            }
        })
        .child(check_panel(data, check, palette))
        .child(history(data, palette))
        .child(action_blockers(data, check, palette))
}

fn original_location(location: &SharedString, palette: Palette) -> Div {
    let mut chunks = Vec::new();
    let mut chunk = String::new();
    let mut count = 0usize;
    for grapheme in location.graphemes(true) {
        if count == 12 {
            chunks.push(std::mem::take(&mut chunk));
            count = 0;
        }
        chunk.push_str(grapheme);
        count += 1;
    }
    if !chunk.is_empty() {
        chunks.push(chunk);
    }
    div()
        .min_w_0()
        .flex()
        .flex_col()
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child(
            "Исходное расположение по сохранённому манифесту",
        )))
        .child(div().min_w_0().flex().flex_wrap().children(chunks.into_iter().map(|chunk| TextStyle::Technical.apply(div().flex_none().whitespace_normal().child(chunk)))))
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child(
            "Это записанное расположение, не актуальная проверка исходного объекта. Переносы только визуальные.",
        )))
}

fn receipt_panel(data: &QuarantineDetailData, palette: Palette) -> Div {
    let panel = section("Записанная квитанция резервной копии", palette);
    let Some(receipt) = &data.receipt else {
        if data.row.known_no_new_copy() {
            return panel.child(notice("Новая копия не создана по записанному результату","Квитанция не записана. Резерв по учёту сохраняется; без квитанции нативная проверка копии не запускается. Это не проверка наличия иных объектов.",false,palette));
        }
        return panel.child(notice(
            "Квитанция не записана",
            "Записанное намерение или резервирование не доказывает существование резервной копии. Нативная проверка копии без квитанции не запускается.",
            true,
            palette,
        ));
    };
    panel
        .child(fact("Байты по квитанции", byte_label(receipt.bytes), palette))
        .child(fact("Время записанной проверки", receipt.verified_at.clone(),palette))
        .child(fact("Состояние метаданных по квитанции", receipt.metadata.label(),palette))
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child(
            "Квитанция фиксирует прежнюю проверку. Она не доказывает состояние резервной копии сейчас, полное сохранение ACL/метаданных, отсутствие конфликтов или разрешение на восстановление.",
        )))
}

fn history(data: &QuarantineDetailData, palette: Palette) -> Div {
    let panel = section("История манифеста", palette);
    if data.events.is_empty() {
        return panel.child(
            TextStyle::Body.apply(
                div()
                    .whitespace_normal()
                    .child("События этой записи не получены."),
            ),
        );
    }
    let panel = panel.children(
        data.events
            .iter()
            .take(QUARANTINE_EVENT_LIMIT)
            .map(|event| {
                div()
                    .min_w_0()
                    .flex()
                    .flex_col()
                    .gap(Spacing::S4.px())
                    .rounded(Radius::Small.px())
                    .p(Spacing::S8.px())
                    .bg(palette.color(C::SurfaceSubtle))
                    .child(
                        TextStyle::BodyEmphasis
                            .apply(div().whitespace_normal().child(event.kind.label())),
                    )
                    .child(
                        TextStyle::Caption.apply(
                            div()
                                .whitespace_normal()
                                .text_color(palette.color(C::TextSecondary))
                                .child(format!("Ревизия {} · {}", event.revision, event.at)),
                        ),
                    )
            }),
    );
    if data.events.len() > QUARANTINE_EVENT_LIMIT {
        panel.child(notice(
            "История отображена частично",
            format!(
                "Показано {} из {} событий.",
                QUARANTINE_EVENT_LIMIT,
                data.events.len()
            ),
            true,
            palette,
        ))
    } else {
        panel
    }
}

#[derive(Clone, Copy)]
enum ActionBlocker {
    NoReceipt,
    UnresolvedManifest,
    UnresolvedRestoreCopy,
    CurrentCopyUnverified,
    OriginalUnverified,
    RestoreExecutorUnavailable,
    PurgeExecutorUnavailable,
    ExpiryIsNotAuthority,
}

impl ActionBlocker {
    const fn label(self) -> &'static str {
        match self {
            Self::NoReceipt => "Не записана квитанция резервной копии.",
            Self::UnresolvedManifest => {
                "Манифест или связанный шаг журнала остаётся нерешённым и требует сверки."
            }
            Self::UnresolvedRestoreCopy => {
                "Нерешённый шаг отдельной копии требует отдельной сверки. Автоматического повтора и освобождения резерва нет."
            }
            Self::CurrentCopyUnverified => "Текущая байтовая сверка копии не подтверждена.",
            Self::OriginalUnverified => {
                "Исходная цель не проверялась; её состояние, конфликты и защита не подтверждены."
            }
            Self::RestoreExecutorUnavailable => {
                "Безопасный исполнитель восстановления с повторной проверкой конкретной цели и необходимой квалификацией недоступен."
            }
            Self::PurgeExecutorUnavailable => {
                "Безопасный исполнитель постоянного удаления резервной копии не доступен."
            }
            Self::ExpiryIsNotAuthority => {
                "Наступление срока — только отметка. Автоматическое удаление и вытеснение записей не выполняются."
            }
        }
    }
}

fn action_blockers(
    data: &QuarantineDetailData,
    check: QuarantineCheckState<'_>,
    palette: Palette,
) -> Div {
    let mut restore = vec![
        ActionBlocker::RestoreExecutorUnavailable,
        ActionBlocker::OriginalUnverified,
    ];
    if data.receipt.is_none() {
        restore.push(ActionBlocker::NoReceipt);
    }
    let unresolved = data.row.journal_unresolved
        || data.row.status == QuarantineManifestStatus::NeedsReconciliation
        || (data.row.status == QuarantineManifestStatus::PendingVerification
            && !data.row.known_no_new_copy());
    if unresolved {
        restore.push(ActionBlocker::UnresolvedManifest);
    }
    if data.row.restore_unresolved {
        restore.push(ActionBlocker::UnresolvedRestoreCopy);
    }
    if !matches!(check,QuarantineCheckState::Ready(report) if current_bytes_matched(report)) {
        restore.push(ActionBlocker::CurrentCopyUnverified);
    }
    let mut purge = vec![
        ActionBlocker::PurgeExecutorUnavailable,
        ActionBlocker::ExpiryIsNotAuthority,
    ];
    if unresolved {
        purge.push(ActionBlocker::UnresolvedManifest);
    }
    if data.row.restore_unresolved {
        purge.push(ActionBlocker::UnresolvedRestoreCopy);
    }
    section("Действия недоступны", palette)
        .child(blocker_panel(
            "Восстановление недоступно",
            &restore,
            palette,
        ))
        .child(blocker_panel(
            "Безвозвратная очистка недоступна",
            &purge,
            palette,
        ))
}

fn blocker_panel(title: &'static str, blockers: &[ActionBlocker], palette: Palette) -> Div {
    div()
        .min_w_0()
        .flex()
        .flex_col()
        .gap(Spacing::S4.px())
        .rounded(Radius::Small.px())
        .p(Spacing::S8.px())
        .bg(palette.color(C::SurfaceSubtle))
        .child(
            TextStyle::BodyEmphasis.apply(
                div()
                    .whitespace_normal()
                    .text_color(palette.color(C::Warning))
                    .child(title),
            ),
        )
        .children(
            blockers.iter().map(|blocker| {
                TextStyle::Body.apply(div().whitespace_normal().child(blocker.label()))
            }),
        )
}
