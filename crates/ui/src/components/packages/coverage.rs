use gpui::{Div, ParentElement, Styled, div};

use crate::theme::{ColorRole as C, Palette, TextStyle};

use super::{PackageCoverageData, section};

/// Bounded registration-observation counters. The owner distinguishes the
/// current accepted snapshot from a previous snapshot or latest attempt.
pub fn package_coverage_panel(data: &PackageCoverageData, palette: Palette) -> Div {
    section("Покрытие регистрации", palette)
        .child(TextStyle::BodyEmphasis.apply(div().whitespace_normal().child(data.status.clone())))
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child(format!(
            "Начало: {} · Окончание: {}",
            data.started_at.as_ref().map_or("не зафиксировано", |value| value.as_ref()),
            data.finished_at.as_ref().map_or("не зафиксировано", |value| value.as_ref()),
        ))))
        .child(TextStyle::Caption.apply(div().whitespace_normal().child(format!(
            "Просмотрено: {} · принято регистраций: {} · повторов: {} · конфликтов наблюдения: {}",
            data.examined, data.emitted, data.duplicates, data.conflicting_observations,
        ))))
        .child(TextStyle::Caption.apply(div().whitespace_normal().child(format!(
            "Пропущено: {} · проблем: {} · неизвестных полей: {}",
            data.skipped, data.issues, data.unknown_fields,
        ))))
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child(
            "Только регистрации выбранной области текущего пользователя. Неизвестные поля — не число пакетов. Это не каталог приобретений Store и не проверка всей системы.",
        )))
}
