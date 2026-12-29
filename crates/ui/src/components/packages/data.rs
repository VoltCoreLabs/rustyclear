//! Read-only aggregate metadata of four fixed package-family data areas.
//! No file/reference identities, paths, actions, or ownership claims.

use gpui::{Div, ParentElement, SharedString, Styled, div};
use unicode_segmentation::UnicodeSegmentation;

use crate::{
    components::portable_catalog::{PortableCoverageData, PortableCoverageStatus},
    theme::{ColorRole as C, Palette, Spacing, TextStyle},
};

use super::{fact, notice, section};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PackageDataCategory {
    LocalState,
    LocalCache,
    RoamingState,
    TempState,
}

impl PackageDataCategory {
    const fn label(self) -> &'static str {
        match self {
            Self::LocalState => "LocalState · локальные данные",
            Self::LocalCache => "LocalCache · локальный кеш",
            Self::RoamingState => "RoamingState · перемещаемые данные",
            Self::TempState => "TempState · временные данные",
        }
    }
}

#[derive(Clone, Copy)]
pub enum PackageDataCategoryOutcome {
    NotRequested,
    NotRunLimit,
    Absent,
    Unavailable,
    Unsafe,
    Changed,
    Sampled(PortableCoverageData),
}

#[derive(Clone, Copy)]
pub struct PackageDataCategoryData {
    pub category: PackageDataCategory,
    pub outcome: PackageDataCategoryOutcome,
}

#[derive(Clone)]
pub struct PackageDataReportData {
    /// Original selected instance that authorized the accepted family sample,
    /// not the currently displayed instance if another family version is open.
    pub source_full_name: SharedString,
    pub source_family_name: SharedString,
    pub revision: u32,
    pub started_at: SharedString,
    pub finished_at: SharedString,
    pub categories: [PackageDataCategoryData; 4],
    pub source_is_selected: bool,
}

/// Separate disclosure before the owner's explicit category selection and
/// consent to start; the caller owns the mask and all native operations.
pub fn package_data_consent_panel(
    full_name: SharedString,
    pfn: SharedString,
    palette: Palette,
) -> Div {
    section("Метаданные данных семейства", palette)
        .child(notice(
            "Только текущий пользователь и выбранное семейство пакета",
            "После отдельного выбора категорий и запуска проверяются только LocalState, LocalCache, RoamingState и TempState, которые вы отметили. Изначально все четыре категории выключены. Требуется выбрать хотя бы одну. Settings не поддерживается и не читается. Другие семейства и профили не проверяются.",
            false,
            palette,
        ))
        .child(identity_fact("Выбранный Package Full Name", &full_name, palette))
        .child(identity_fact("Выбранный Package Family Name", &pfn, palette))
        .child(TextStyle::Body.apply(div().whitespace_normal().child(
            "Предел: до 256 прямых элементов на категорию, до 1024 всего, 20 с кооперативно. Ожидание Windows может занять дольше и задержать другие запросы локального каталога. Вложенные папки не обходятся; содержимое файлов не читается. Суммы учитывают только принятые уникальные обычные файлы с одной жёсткой ссылкой.",
        )))
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child(
            "В локальном каталоге сохраняются исходное полное имя и семейство, выбранные категории, время наблюдения и агрегаты, без путей, имён дочерних элементов, файловых идентификаторов или содержимого. Не более 128 отчётов на текущий снимок (до 32 КиБ на отчёт) без автоматического вытеснения; новый принятый снимок регистрации очищает прежние отчёты. Данные могут использоваться разными версиями одного семейства. Размеры не являются полным объёмом данных или оценкой освобождения места; никаких действий очистки не выполняется.",
        )))
}

/// Previously accepted family report only. No current state, subtree total,
/// exclusive possession or mutation permission is inferred from this result.
pub fn package_data_report_panel(data: &PackageDataReportData, palette: Palette) -> Div {
    let source_note = if data.source_is_selected {
        "Отчёт получен при проверке выбранного полного имени пакета. Он всё равно является историческим наблюдением, а не текущей проверкой."
    } else {
        "Отчёт получен при проверке другого сохранённого экземпляра того же семейства. Данные семейства не считаются отдельной новой выборкой для открытого экземпляра; результат не складывается с размерами других версий."
    };
    section("Сохранённое наблюдение данных семейства", palette)
        .child(notice("Исторические метаданные семейства", source_note, false, palette))
        .child(identity_fact("Исходный Package Full Name", &data.source_full_name, palette))
        .child(identity_fact("Исходный Package Family Name", &data.source_family_name, palette))
        .child(fact("Ревизия отчёта", data.revision.to_string(), palette))
        .child(fact("Начало наблюдения", data.started_at.clone(), palette))
        .child(fact("Окончание наблюдения", data.finished_at.clone(), palette))
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child(
            "Для каждой категории отдельно указано, была ли она запрошена и что фактически наблюдалось. Размеры берутся только из принятых прямых обычных файлов; неизвестные размеры не заменяются нулём.",
        )))
        .children(data.categories.iter().map(|category| category_panel(*category, palette)))
        .child(notice(
            "Settings не проверяется",
            "Эта область не входит в доступные области наблюдения. Данные не прочитаны, размер неизвестен.",
            false,
            palette,
        ))
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child(
            "Объекты могут использоваться несколькими версиями семейства. Отчёт не доказывает текущее наличие, исключительную принадлежность, возможность удаления или размер освобождаемого пространства.",
        )))
}

fn category_panel(category: PackageDataCategoryData, palette: Palette) -> Div {
    let panel = section(category.category.label(), palette);
    let (label, detail, warning) = match category.outcome {
        PackageDataCategoryOutcome::NotRequested => (
            "Не запрошено",
            "Эта категория не была выбрана. Размер неизвестен.",
            false,
        ),
        PackageDataCategoryOutcome::NotRunLimit => (
            "Запрошено, не выполнено из-за лимита",
            "Категория не прочитана. Размер неизвестен.",
            true,
        ),
        PackageDataCategoryOutcome::Absent => (
            "Не обнаружена при проверке",
            "По точному наблюдению категория отсутствовала на тот момент. Это не число файлов и не нулевой размер; текущее состояние неизвестно.",
            false,
        ),
        PackageDataCategoryOutcome::Unavailable => (
            "Запрошено, недоступно",
            "Не удалось получить подтверждённое наблюдение. Размер неизвестен.",
            true,
        ),
        PackageDataCategoryOutcome::Unsafe => (
            "Запрошено, не допущено безопасной проверкой",
            "Подтверждённая область чтения не получена. Размер неизвестен.",
            true,
        ),
        PackageDataCategoryOutcome::Changed => (
            "Запрошено, изменилось при проверке",
            "Стабильная выборка не подтверждена. Размер неизвестен.",
            true,
        ),
        PackageDataCategoryOutcome::Sampled(coverage) => {
            return sampled_panel(panel, coverage, palette);
        }
    };
    panel.child(notice(label, detail, warning, palette))
}

fn sampled_panel(panel: Div, coverage: PortableCoverageData, palette: Palette) -> Div {
    let (label, warning) = match coverage.status {
        PortableCoverageStatus::Complete => ("Запрошено · завершено в объёме чтения", false),
        PortableCoverageStatus::Partial => ("Запрошено · частичное наблюдение", true),
        PortableCoverageStatus::Truncated => ("Запрошено · достигнут предел наблюдения", true),
    };
    panel.child(TextStyle::BodyEmphasis.apply(div().whitespace_normal().text_color(palette.color(if warning {C::Warning}else{C::Info})).child(label)))
        .child(TextStyle::Caption.apply(div().whitespace_normal().child(format!(
            "Просмотрено: {} · принято файлов: {} · каталогов: {} · пропущено: {}", coverage.entries_seen, coverage.files, coverage.directories, coverage.skipped,
        ))))
        .child(TextStyle::Caption.apply(div().whitespace_normal().child(format!(
            "Уникальных файлов в суммах: {} · пропущено с жёсткими ссылками: {} · без принятого размера: {} · проблем: {}", coverage.unique_files, coverage.hardlinked_entries, coverage.unknown_size_files, coverage.issues,
        ))))
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child(
            "Причины пропуска могут пересекаться. Каталоги учитываются только как прямые элементы, не по размеру содержимого.",
        )))
        .child(fact("Известная логическая сумма прямых файлов", size_label(coverage, coverage.logical_bytes), palette))
        .child(fact("Известная выделенная сумма прямых файлов", size_label(coverage, coverage.allocated_bytes), palette))
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child(
            "Это сумма только принятых файлов, не полный размер дерева и не объём, который можно освободить.",
        )))
}

fn size_label(coverage: PortableCoverageData, bytes: u64) -> SharedString {
    if coverage.unique_files == 0 && coverage.status != PortableCoverageStatus::Complete {
        return "Не определено".into();
    }
    format!("{bytes} Б").into()
}

/// Retain exact FullName/PFN text, including long unbroken names, at narrow widths.
fn identity_fact(label: &'static str, text: &SharedString, palette: Palette) -> Div {
    let mut parts = Vec::new();
    let mut part = String::new();
    for (index, grapheme) in text.as_ref().graphemes(true).enumerate() {
        if index != 0 && index.is_multiple_of(12) {
            parts.push(std::mem::take(&mut part));
        }
        part.push_str(grapheme);
    }
    if !part.is_empty() {
        parts.push(part);
    }
    div()
        .min_w_0()
        .flex()
        .flex_col()
        .gap(Spacing::S4.px())
        .child(
            TextStyle::Caption.apply(
                div()
                    .whitespace_normal()
                    .text_color(palette.color(C::TextSecondary))
                    .child(label),
            ),
        )
        .child(
            div()
                .min_w_0()
                .flex()
                .flex_wrap()
                .children(parts.into_iter().map(|part| {
                    TextStyle::Technical.apply(div().flex_none().whitespace_normal().child(part))
                })),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sampled_sizes_distinguish_unknown_from_observed_zero() {
        let coverage = PortableCoverageData {
            status: PortableCoverageStatus::Partial,
            entries_seen: 1,
            files: 0,
            directories: 0,
            skipped: 1,
            unique_files: 0,
            hardlinked_entries: 0,
            unknown_size_files: 1,
            issues: 0,
            logical_bytes: 0,
            allocated_bytes: 0,
        };
        assert_eq!(size_label(coverage, 0).as_ref(), "Не определено");
        let empty = PortableCoverageData {
            status: PortableCoverageStatus::Complete,
            entries_seen: 0,
            skipped: 0,
            unknown_size_files: 0,
            ..coverage
        };
        assert_eq!(size_label(empty, 0).as_ref(), "0 Б");
        let known = PortableCoverageData {
            entries_seen: 2,
            files: 1,
            unique_files: 1,
            logical_bytes: 4096,
            allocated_bytes: 8192,
            ..coverage
        };
        assert_eq!(size_label(known, known.logical_bytes).as_ref(), "4096 Б");
        assert_eq!(size_label(known, known.allocated_bytes).as_ref(), "8192 Б");
    }
}
