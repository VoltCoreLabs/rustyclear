use super::{QuarantinePolicyData, byte_label, fact, notice, section};
use crate::theme::{ColorRole as C, Palette, TextStyle};
use gpui::{Div, ParentElement, Styled, div};

/// Current recorded accounting and future-only settings, never physical disk
/// usage, a garbage collector, or an instruction to evict current records.
pub fn quarantine_policy_panel(data: &QuarantinePolicyData, palette: Palette) -> Div {
    let mut panel = section("Карантин · локальные настройки и учёт", palette)
        .child(fact("Версия настроек", data.revision.to_string(), palette))
        .child(fact("Срок для будущих записей", data.retention.label(), palette))
        .child(fact("Лимит резервирования для будущих записей", data.quota.label(), palette))
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child(
            "Изменение этих настроек не меняет срок существующей записи, не удаляет копии, не очищает журнал и не запускает автоматическое вытеснение. Наступление срока — только отметка.",
        )))
        .child(fact("Записей в учёте", data.items.to_string(), palette))
        .child(fact("Манифесты со статусом ожидания проверки", data.pending.to_string(), palette))
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child("Этот счётчик отражает исходный статус манифеста и может включать известные завершённые попытки без новой копии; это не число выполняющихся операций.")))
        .child(fact("Квитанция записана", data.verified.to_string(), palette))
        .child(fact("Требуют сверки", data.needs_reconciliation.to_string(), palette))
        .child(fact("Зарезервировано по учёту", byte_label(data.reserved_bytes), palette))
        .child(fact("Записано квитанциями резервных копий", byte_label(data.recorded_backup_bytes), palette))
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child(
            "Это значения локального учёта, а не измеренный размер хранилища или свободное место на диске. Записанные байты не доказывают текущего существования копий. Счётчики резервирования и квитанций не складываются как общий размер.",
        )));
    if data.reserved_bytes > data.quota.bytes() {
        panel = panel.child(notice(
            "Резерв превышает выбранный лимит",
            "Лимит относится к будущим резервированиям. Существующие записи и их копии не удаляются автоматически.",
            true,
            palette,
        ));
    }
    panel
}
