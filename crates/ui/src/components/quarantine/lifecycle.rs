//! Historical copy-only file lifecycle evidence. A recorded separate fixture
//! copy is not restoration of the original or production restore authority.

use gpui::{Div, ParentElement, SharedString, Styled, div};

use crate::theme::{ColorRole as C, Palette, TextStyle};

use super::{QuarantinePayloadKind, byte_label, fact, notice, section};

#[derive(Clone)]
pub struct QuarantineFileLifecycleData {
    pub source_bytes: u64,
    pub source_observed_at: SharedString,
    pub source_recorded_at: SharedString,
    pub restore_intent: Option<QuarantineRestoreCopyIntentData>,
    pub restore_outcome: Option<QuarantineRestoreCopyOutcomeData>,
}

#[derive(Clone)]
pub struct QuarantineRestoreCopyIntentData {
    /// Actual recorded intent for a separate, isolated fixture leaf only.
    pub recorded_at: SharedString,
}

#[derive(Clone)]
pub struct QuarantineRestoreCopyOutcomeData {
    pub recorded_at: SharedString,
    pub disposition: QuarantineRestoreCopyDisposition,
}

#[derive(Clone)]
pub enum QuarantineRestoreCopyDisposition {
    VerifiedNewCopy {
        bytes: u64,
        verified_at: SharedString,
    },
    SkippedConflict,
    Uncertain,
}

/// These DTOs deliberately carry no original/destination paths, identities,
/// opaque references or hashes. Only validated persisted lifecycle data is
/// projected; observed source and separate-copy samples are historical.
pub(super) fn file_lifecycle_panel(
    data: Option<&QuarantineFileLifecycleData>,
    kind: QuarantinePayloadKind,
    palette: Palette,
) -> Div {
    let panel = section("Историческое наблюдение и отдельная копия", palette);
    if kind != QuarantinePayloadKind::File {
        return panel.child(
            TextStyle::Body.apply(
                div()
                    .whitespace_normal()
                    .child("Отдельный файловый сценарий не применяется к значению реестра."),
            ),
        );
    }
    let Some(data) = data else {
        return panel.child(TextStyle::Body.apply(div().whitespace_normal().child(
            "Для этой записи не сохранены отдельные исторические сведения о наблюдении исходного файла и создании отдельной копии. Это не подтверждает наличие или отсутствие исходного файла сейчас.",
        )));
    };
    let panel = panel
        .child(notice(
            "Наблюдение исходного файла в прошлом",
            "После проверки резервной копии было записано точное наблюдение исходного файла. Оно относится к тому моменту; не подтверждает текущее наличие, состояние исходного объекта или выполнение действия над ним.",
            false,
            palette,
        ))
        .child(fact("Байты исходного файла по наблюдению", byte_label(data.source_bytes), palette))
        .child(fact("Время наблюдения исходного файла", data.source_observed_at.clone(), palette))
        .child(fact("Время записи наблюдения", data.source_recorded_at.clone(), palette));
    let Some(intent) = &data.restore_intent else {
        return if data.restore_outcome.is_some() {
            panel.child(notice(
                "Несогласованная запись результата",
                "Намерение создать отдельную копию отсутствует; результат создания копии не подтверждён интерфейсом.",
                true,
                palette,
            ))
        } else {
            panel.child(notice(
                "Создание отдельной копии не записано",
                "Нет записанного намерения и результата отдельного копирования. Это не означает, что исходный файл проверен или восстановлен.",
                false,
                palette,
            ))
        };
    };
    let panel = panel
        .child(fact("Намерение создать отдельную копию записано", intent.recorded_at.clone(),palette))
        .child(fact("Назначение", "Отдельный файл тестового сценария, не исходное расположение",palette))
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child(
            "Это зафиксированная история контролируемого сценария копирования, а не штатное восстановление исходного пути. Идентификаторы и расположение отдельной копии не раскрываются.",
        )));
    let Some(outcome) = &data.restore_outcome else {
        return panel.child(notice(
            "Результат отдельного копирования не записан",
            "Записано намерение, но результат не подтверждён. Шаг требует сверки; автоматического повтора, восстановления или очистки нет.",
            true,
            palette,
        ));
    };
    let panel = panel.child(fact(
        "Время записи результата",
        outcome.recorded_at.clone(),
        palette,
    ));
    match &outcome.disposition {
        QuarantineRestoreCopyDisposition::VerifiedNewCopy { bytes, verified_at } => panel
            .child(notice(
                "Отдельная новая копия была подтверждена",
                "В историческом контролируемом сценарии новый отдельный файл был сверён. Это не подтверждает текущего наличия или состояния копии, восстановление исходного пути или право на штатное восстановление.",
                false,
                palette,
            ))
            .child(fact("Байты отдельной копии по записанной сверке",byte_label(*bytes),palette))
            .child(fact("Время сверки отдельной копии",verified_at.clone(),palette)),
        QuarantineRestoreCopyDisposition::SkippedConflict => panel.child(notice(
            "Отдельное копирование пропущено из-за конфликта",
            "По записанному результату новая копия не была создана из-за конфликта назначения. Исходный объект не восстанавливался; текущие файлы не проверяются.",
            true,
            palette,
        )),
        QuarantineRestoreCopyDisposition::Uncertain => panel.child(notice(
            "Результат отдельного копирования неопределён",
            "Записанный результат не подтверждает создание новой копии. Шаг требует сверки; автоматического повтора, восстановления или удаления нет.",
            true,
            palette,
        )),
    }
}
