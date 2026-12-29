//! Verification-only presentation, distinct from recorded manifest history.

use gpui::{Div, ParentElement, Styled, div};

use crate::theme::{ColorRole as C, Palette, TextStyle};

use super::{
    QuarantineArtifactStatus, QuarantineCheckData, QuarantineCheckMode, QuarantineCheckState,
    QuarantineDetailData, QuarantineRecoveryAssessment, QuarantineVaultStatus, byte_label, fact,
    notice, section,
};

/// Separate explicit consent text for checking the selected existing copy.
/// Metadata-only inspection and byte verification are separate read-only actions.
pub fn quarantine_verify_consent_panel(
    mode: QuarantineCheckMode,
    recorded_bytes: u64,
    palette: Palette,
) -> Div {
    let panel = section("Проверка выбранной резервной копии", palette);
    match mode {
        QuarantineCheckMode::InspectMetadata => panel
            .child(fact("Размер по записанной квитанции", byte_label(recorded_bytes), palette))
            .child(notice(
                "Предлагается только проверка метаданных копии",
                "Будут проверены наличие, физическая привязка и доступные метаданные только существующей контролируемой резервной копии выбранной записи. Содержимое копии не читается, контрольная сумма не вычисляется. Исходный объект не читается. Это не сверка байтов и не восстановление.",
                false,
                palette,
            ))
            .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child(
                "Для проверки байтов требуется отдельное явное действие. Проверка метаданных не изменяет манифест, квитанцию, резервирование или статус операции и не запускает повторные действия.",
            ))),
        QuarantineCheckMode::VerifyBytes => panel
            .child(fact("Размер по записанной квитанции", byte_label(recorded_bytes), palette))
            .child(notice(
                "Предлагается только сверка байтов копии",
                "Будут прочитаны байты только существующей контролируемой резервной копии выбранной записи и сопоставлены с записанными размером и контрольной суммой. Исходный объект не читается. Содержимое и контрольная сумма не показываются; копия не запускается, не восстанавливается и не удаляется.",
                false,
                palette,
            ))
            .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child(
                "Предел копии 512 МиБ; ограничение работы до 30 секунд и кооперативная отмена между вызовами. Это не гарантия длительности отдельного системного вызова. Проверка не изменяет манифест, квитанцию или статус операции и не запускает повторные действия.",
            ))),
    }
}

impl QuarantineVaultStatus {
    const fn label(self) -> &'static str {
        match self {
            Self::Qualified => "Подтверждена защищённая область чтения",
            Self::Absent => "Хранилище не найдено",
            Self::UnsafeOrUnavailable => "Безопасная область недоступна или не подтверждена",
            Self::Cancelled => "Отменено",
            Self::Unsupported => "Не поддерживается",
        }
    }
}

impl QuarantineArtifactStatus {
    const fn label(self) -> &'static str {
        match self {
            Self::PresentUnverified => "Копия присутствует по метаданным; байты не сверены",
            Self::BytesMatched => "Байты сопоставлены с квитанцией",
            Self::Absent => "Копия не найдена",
            Self::IdentityMismatch => "Физическая привязка не совпала",
            Self::MetadataMismatch => "Метаданные не совпали",
            Self::DigestMismatch => "Контрольная сумма не совпала",
            Self::UnsafeOrUnavailable => "Безопасная копия недоступна или не подтверждена",
            Self::Cancelled => "Отменено",
            Self::Unsupported => "Не поддерживается",
            Self::Limit => "Достигнут предел проверки",
        }
    }
}

impl QuarantineRecoveryAssessment {
    const fn label(self) -> &'static str {
        match self {
            Self::NoReceiptRecorded => "Нет записанной квитанции",
            Self::RecordedReceiptNotChecked => "Квитанция есть; текущая копия не проверена",
            Self::PayloadPresentUnverified => "Копия наблюдалась; байты не подтверждены",
            Self::RecordedBytesMatched => "Байты совпали с записанной квитанцией",
            Self::BackupMissingOrChanged => "Копия отсутствует или изменилась",
            Self::Unavailable => "Проверка недоступна",
            Self::Historical => "Историческая запись",
        }
    }

    const fn detail(self) -> &'static str {
        match self {
            Self::NoReceiptRecorded => {
                "Нативная проверка копии без записанной квитанции не выполняется."
            }
            Self::RecordedReceiptNotChecked => {
                "Ранее записанная квитанция не подтверждает текущую копию."
            }
            Self::PayloadPresentUnverified => {
                "Получены сведения о наличии копии; это не подтверждает соответствие её байтов квитанции."
            }
            Self::RecordedBytesMatched => {
                "На момент сверки байты соответствовали записанной квитанции. Это не подтверждает текущее состояние исходника или возможность восстановления."
            }
            Self::BackupMissingOrChanged => {
                "Отсутствие или несоответствие резервной копии не подтверждает состояние исходного объекта. Повтор действий не выполняется."
            }
            Self::Unavailable => {
                "Достоверный результат не получен; это не доказательство отсутствия копии."
            }
            Self::Historical => {
                "История не подтверждает текущего существования или пригодности резервной копии."
            }
        }
    }
}

pub(super) fn current_bytes_matched(data: &QuarantineCheckData) -> bool {
    data.mode == QuarantineCheckMode::VerifyBytes
        && data.assessment == QuarantineRecoveryAssessment::RecordedBytesMatched
        && data.artifact == Some(QuarantineArtifactStatus::BytesMatched)
        && matches!(data.vault, None | Some(QuarantineVaultStatus::Qualified))
}

pub(super) fn check_panel(
    data: &QuarantineDetailData,
    check: QuarantineCheckState<'_>,
    palette: Palette,
) -> Div {
    let panel = section("Текущая проверка резервной копии", palette);
    if data.receipt.is_none() {
        return panel.child(notice(
            "Нет записанной квитанции",
            "Нативная проверка копии не выполняется. Наличие оригинала неизвестно.",
            true,
            palette,
        ));
    }
    match check {
        QuarantineCheckState::NotRequested => panel.child(notice(
            "Квитанция сохранена; текущая копия не проверялась",
            "Проверка метаданных и сверка байтов требуют отдельных явных действий. Состояние исходника неизвестно.",
            false,
            palette,
        )),
        QuarantineCheckState::Inspecting => panel.child(notice(
            "Проверяем допустимые метаданные выбранной копии",
            "Результат ещё не получен. Содержимое копии не читается, контрольная сумма не вычисляется. Исходный объект не читается.",
            false,
            palette,
        )),
        QuarantineCheckState::Verifying => panel.child(notice(
            "Сверяем байты выбранной резервной копии",
            "Результат ещё не получен. Это не восстановление и не проверка исходного объекта.",
            false,
            palette,
        )),
        QuarantineCheckState::Cancelling => panel.child(notice(
            "Отменяем проверку копии",
            "Ожидаем завершения текущего чтения. Новый результат не подтверждён.",
            true,
            palette,
        )),
        QuarantineCheckState::Cancelled => panel.child(notice(
            "Проверка отменена",
            "Квитанция не изменялась. Текущий результат не подтверждён.",
            true,
            palette,
        )),
        QuarantineCheckState::Error => panel.child(notice(
            "Не удалось выполнить проверку",
            "Достоверный текущий результат не получен. Квитанция не изменялась.",
            true,
            palette,
        )),
        QuarantineCheckState::Ready(report) => {
            let matched = current_bytes_matched(report);
            let inconsistent_match = !matched
                && (report.assessment == QuarantineRecoveryAssessment::RecordedBytesMatched
                    || report.artifact == Some(QuarantineArtifactStatus::BytesMatched));
            let (label, detail) = if inconsistent_match {
                (
                    "Сверка байтов не подтверждена",
                    "Полученные сведения не подтверждают полный согласованный результат сверки выбранной копии.",
                )
            } else {
                (report.assessment.label(), report.assessment.detail())
            };
            let mut panel = panel
                .child(notice(label, detail, !matched, palette))
                .child(fact(
                    "Режим проверки",
                    match report.mode {
                        QuarantineCheckMode::InspectMetadata => "Метаданные (не сверка байтов)",
                        QuarantineCheckMode::VerifyBytes => "Сверка записанных байтов копии",
                    },
                    palette,
                ));
            if let Some(time) = &report.checked_at {
                panel = panel.child(fact("Время наблюдения", time.clone(), palette));
            } else {
                panel = panel.child(fact("Время наблюдения", "Не зафиксировано", palette));
            }
            if let Some(status) = report.vault {
                panel = panel.child(fact("Область хранилища", status.label(), palette));
            }
            if let Some(status) = report.artifact {
                panel = panel.child(fact(
                    "Наблюдение копии",
                    if inconsistent_match && status == QuarantineArtifactStatus::BytesMatched {
                        "Полный результат не подтверждён"
                    } else {
                        status.label()
                    },
                    palette,
                ));
            }
            panel.child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child(
                "Текущая проверка не изменяет запись, квитанцию, исходный объект или статус операции и не предоставляет права на восстановление или очистку.",
            )))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn current_match_requires_actual_byte_observation() {
        let mut data = QuarantineCheckData {
            mode: QuarantineCheckMode::VerifyBytes,
            assessment: QuarantineRecoveryAssessment::RecordedBytesMatched,
            vault: Some(QuarantineVaultStatus::Qualified),
            artifact: Some(QuarantineArtifactStatus::BytesMatched),
            checked_at: Some("test observation".into()),
        };
        assert!(current_bytes_matched(&data));
        data.mode = QuarantineCheckMode::InspectMetadata;
        assert!(!current_bytes_matched(&data));
        data.mode = QuarantineCheckMode::VerifyBytes;
        data.checked_at = None;
        data.vault = None;
        // A receipt-only worker may return an actual artifact result without
        // a standalone vault observation or a trustworthy wall clock sample.
        assert!(current_bytes_matched(&data));
        data.vault = Some(QuarantineVaultStatus::UnsafeOrUnavailable);
        assert!(!current_bytes_matched(&data));
        data.vault = None;
        data.assessment = QuarantineRecoveryAssessment::RecordedReceiptNotChecked;
        assert!(!current_bytes_matched(&data));
    }
}
