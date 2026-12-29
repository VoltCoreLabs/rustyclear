//! Historical, isolated registry-value copy evidence. Numeric registry type
//! and byte count are metadata only; no hive, view, key, value name, identity,
//! digest, locator or data are present in this presentation DTO.

use gpui::{Div, ParentElement, SharedString, Styled, div};

use crate::theme::{Palette, TextStyle};

use super::{byte_label, fact, notice, section};

#[derive(Clone)]
pub struct QuarantineRegistryLifecycleData {
    pub source_value_type: u32,
    pub source_bytes: u64,
    pub source_observed_at: SharedString,
    pub source_recorded_at: SharedString,
    pub restore_intent: Option<QuarantineRestoreRegistryIntentData>,
    pub restore_outcome: Option<QuarantineRestoreRegistryOutcomeData>,
}

#[derive(Clone)]
pub struct QuarantineRestoreRegistryIntentData {
    /// Actual recorded intent for a separate, isolated fixture subkey.
    pub recorded_at: SharedString,
}

#[derive(Clone)]
pub struct QuarantineRestoreRegistryOutcomeData {
    pub recorded_at: SharedString,
    pub disposition: QuarantineRestoreRegistryDisposition,
}

#[derive(Clone)]
pub enum QuarantineRestoreRegistryDisposition {
    VerifiedNewValue {
        value_type: u32,
        bytes: u64,
        verified_at: SharedString,
    },
    SkippedConflict,
    Uncertain,
}

fn type_label(value_type: u32) -> SharedString {
    // Preserve the actual numeric type even for types outside the standard
    // REG_* numeric range. Never decode or assume a value's content.
    if value_type <= 11 {
        format!("Код {value_type} (0x{value_type:08X})").into()
    } else {
        format!("Неизвестный числовой тип · код {value_type} (0x{value_type:08X})").into()
    }
}

/// Actual validated, persisted isolated registry fixture metadata. Source
/// samples and separate target outcomes are historical: no current existence,
/// restoration of the original, or production mutation permission is inferred.
pub(super) fn registry_lifecycle_panel(
    data: Option<&QuarantineRegistryLifecycleData>,
    palette: Palette,
) -> Div {
    let panel = section(
        "Историческое наблюдение и отдельная копия значения реестра",
        palette,
    );
    let Some(data) = data else {
        return panel.child(TextStyle::Body.apply(div().whitespace_normal().child(
            "Для этой записи не сохранены отдельные исторические сведения о наблюдении исходного значения и изолированном копировании. Это не подтверждает наличие или отсутствие исходного значения сейчас.",
        )));
    };
    let panel = panel
        .child(notice(
            "Наблюдение исходного значения в прошлом",
            "После сверки резервной копии было записано историческое наблюдение исходного значения. Оно относится к тому моменту; не подтверждает текущее наличие, состояние или выполнение действия над исходным значением.",
            false,
            palette,
        ))
        .child(fact("Числовой тип исходного значения по наблюдению", type_label(data.source_value_type), palette))
        .child(fact("Байты исходного значения по наблюдению", byte_label(data.source_bytes), palette))
        .child(fact("Время наблюдения исходного значения", data.source_observed_at.clone(), palette))
        .child(fact("Время записи наблюдения", data.source_recorded_at.clone(), palette));
    let Some(intent) = &data.restore_intent else {
        return if data.restore_outcome.is_some() {
            panel.child(notice(
                "Несогласованная запись результата",
                "Намерение создать отдельное значение отсутствует; результат изолированного копирования не подтверждён интерфейсом.",
                true,
                palette,
            ))
        } else {
            panel.child(notice(
                "Создание отдельного значения не записано",
                "Нет записанного намерения и результата отдельного копирования. Это не доказательство восстановления или текущего состояния исходного значения.",
                false,
                palette,
            ))
        };
    };
    let panel = panel
        .child(fact("Намерение создать отдельное значение записано", intent.recorded_at.clone(), palette))
        .child(fact("Назначение", "Отдельный подраздел изолированного тестового сценария, не исходное расположение", palette))
        .child(TextStyle::Caption.apply(div().whitespace_normal().child(
            "Показана история контролируемого сценария работы с отдельным значением. Это не штатное восстановление исходного реестра. Область реестра, представление, ключ, имя значения, данные и идентификаторы не раскрываются.",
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
        QuarantineRestoreRegistryDisposition::VerifiedNewValue {
            value_type, bytes, verified_at,
        } => panel
            .child(notice(
                "Отдельное новое значение было подтверждено",
                "В историческом изолированном тестовом сценарии новое отдельное значение было сверено. Это не подтверждает его текущее наличие или состояние, восстановление исходного реестра или право на штатное восстановление.",
                false,
                palette,
            ))
            .child(fact("Числовой тип отдельного значения по записанной сверке", type_label(*value_type), palette))
            .child(fact("Байты отдельного значения по записанной сверке", byte_label(*bytes), palette))
            .child(fact("Время сверки отдельного значения", verified_at.clone(), palette)),
        QuarantineRestoreRegistryDisposition::SkippedConflict => panel.child(notice(
            "Отдельное копирование пропущено из-за конфликта",
            "По записанному результату новое отдельное значение не было создано из-за конфликта назначения. Исходное значение не восстанавливалось; текущие значения не проверяются.",
            true,
            palette,
        )),
        QuarantineRestoreRegistryDisposition::Uncertain => panel.child(notice(
            "Результат отдельного копирования неопределён",
            "Записанный результат не подтверждает создание нового значения. Шаг требует сверки; автоматического повтора, восстановления или удаления нет.",
            true,
            palette,
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_type_label_preserves_unknown_numeric_code() {
        assert_eq!(type_label(0).to_string(), "Код 0 (0x00000000)");
        assert_eq!(type_label(11).to_string(), "Код 11 (0x0000000B)");
        assert_eq!(
            type_label(u32::MAX).to_string(),
            "Неизвестный числовой тип · код 4294967295 (0xFFFFFFFF)"
        );
    }
}
