//! Display of accepted direct AppX/MSIX references for a selected registration.
//! No native query, reverse/transitive graph, or deployment authority is exposed.

use gpui::{Div, ParentElement, SharedString, Styled, div};
use unicode_segmentation::UnicodeSegmentation;

use crate::theme::{ColorRole as C, Palette, Radius, Spacing, TextStyle};

use super::{fact, notice, section};

const DIRECT_PEER_LIMIT: usize = 640;

#[derive(Clone)]
pub struct PackageDependencyKnownData {
    /// Metadata from the matching exact ID in the same saved catalogue snapshot,
    /// not a fresh property read of the referenced package.
    pub name: SharedString,
    pub full_name: SharedString,
}

#[derive(Clone)]
pub struct PackageDependencyReportData {
    pub started_at: SharedString,
    pub finished_at: SharedString,
    pub revision: u32,
    /// Each examined count includes the selected head and duplicate instances.
    pub first_examined: u32,
    pub second_examined: u32,
    pub first_duplicates: u32,
    pub second_duplicates: u32,
    /// Unique direct references not matched to the same saved snapshot.
    /// No name or identifier of an unmatched reference reaches this projection.
    pub unmatched: u32,
    pub known: Vec<PackageDependencyKnownData>,
}

/// Separate disclosure for an explicit new query. The caller implements all
/// actions and generation guards; this panel has no native side effects.
pub fn package_dependency_consent_panel(head_full_name: SharedString, palette: Palette) -> Div {
    section("Проверка прямых зависимостей", palette)
        .child(notice(
            "Только выбранная регистрация текущего пользователя",
            "Windows запрашивается дважды для точного полного имени выбранного пакета. Используются только базовые сведения HEAD и DIRECT: запись самого пакета и прямые ссылки. Дополнительные типы ссылок RESOURCE, BUNDLE, OPTIONAL, DYNAMIC и HOSTRUNTIME специально не запрашиваются.",
            false,
            palette,
        ))
        .child(full_name_fact("Выбранный Package Full Name", &head_full_name, palette))
        .child(TextStyle::Body.apply(div().whitespace_normal().child(
            "Предел каждой выборки: 641 запись, включая выбранный пакет, и 2 МиБ буфера; общий срок 20 с кооперативно. Ожидание ответа Windows может занять дольше и задержать другие запросы локального каталога. Принимаются только две совпадающие проверки набора прямых ссылок и числа повторов.",
        )))
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child(
            "В локальном каталоге сохраняется принятый отчёт: известные ссылки на ID той же сохранённой выборки регистрации и число несопоставленных ссылок без их имён или путей. Не более 128 отчётов на текущий снимок, без автоматического вытеснения. Принятый новый снимок регистрации очищает отчёты предыдущего; новый отчёт создаётся только по отдельному запросу. Это не доказательство удаления пакетов. Возвращаемое API временное поле расположения игнорируется: путь не открывается и не сохраняется. Файлы, манифесты и другие пользователи не читаются. Обратные и транзитивные зависимости, владение и разрешение удаления не определяются.",
        )))
}

/// Historical, accepted two-sample report. It is not a continuous view of
/// Windows and cannot authorize any deployment or removal operation.
pub fn package_dependency_report_panel(
    data: &PackageDependencyReportData,
    palette: Palette,
) -> Div {
    let mut panel = section("Прямые ссылки по двум наблюдениям", palette)
        .child(notice(
            "Сохранённое наблюдение, не текущая проверка всех пакетов",
            "Совпали два набора базовых прямых ссылок и их повторы для выбранной регистрации. Метаданные известных пакетов взяты из того же сохранённого снимка каталога. Это не новое подтверждение регистрации, наличия файлов, исправности или принадлежности каждого связанного пакета.",
            false,
            palette,
        ))
        .child(fact("Ревизия отчёта", data.revision.to_string(), palette))
        .child(fact("Начало наблюдения", data.started_at.clone(), palette))
        .child(fact("Окончание наблюдения", data.finished_at.clone(), palette))
        .child(fact("Первая выборка", format!("Просмотрено: {} · повторов: {}", data.first_examined, data.first_duplicates), palette))
        .child(fact("Вторая выборка", format!("Просмотрено: {} · повторов: {}", data.second_examined, data.second_duplicates), palette))
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child(
            "В число просмотренных входит сам выбранный пакет; повторы учитываются отдельно.",
        )))
        .child(fact("Известные прямые ссылки", data.known.len().to_string(), palette))
        .child(fact("Несопоставленные прямые ссылки", data.unmatched.to_string(), palette));
    if data.unmatched != 0 {
        panel = panel.child(notice(
            "Часть прямых ссылок не сопоставлена",
            "Их имена, идентификаторы и пути не сохранены. Отсутствие совпадения с локальным снимком не означает отсутствия или удаления пакета в Windows.",
            true,
            palette,
        ));
    }
    let mut known = section("Пакеты из сохранённого снимка", palette);
    if data.known.is_empty() {
        known = known.child(TextStyle::Body.apply(div().whitespace_normal().child(
            if data.unmatched == 0 {
                "В двух принятых базовых выборках не наблюдалось прямых ссылок помимо самого пакета. Это не доказательство отсутствия других зависимостей."
            } else {
                "Ни одна наблюдавшаяся прямая ссылка не сопоставлена с сохранённым снимком."
            },
        )));
    } else {
        known = known.children(data.known.iter().take(DIRECT_PEER_LIMIT).map(|row| {
            div()
                .min_w_0()
                .flex()
                .flex_col()
                .gap(Spacing::S4.px())
                .rounded(Radius::Small.px())
                .bg(palette.color(C::SurfaceSubtle))
                .p(Spacing::S8.px())
                .child(
                    TextStyle::BodyEmphasis
                        .apply(div().whitespace_normal().child(row.name.clone())),
                )
                .child(full_name_fact(
                    "Package Full Name из снимка",
                    &row.full_name,
                    palette,
                ))
        }));
        if data.known.len() > DIRECT_PEER_LIMIT {
            known = known.child(notice(
                "Известные ссылки показаны частично",
                format!(
                    "Показано {} из {} переданных ссылок.",
                    DIRECT_PEER_LIMIT,
                    data.known.len()
                ),
                true,
                palette,
            ));
        }
    }
    panel.child(known).child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child(
        "Только HEAD и DIRECT; иные типы, обратные и транзитивные связи не исследовались. Эти сведения не устанавливают исключительное владение, безопасность удаления или право изменить любой пакет.",
    )))
}

/// Preserve exact text for long unbroken full names, providing actual visual
/// wrap even in a narrow inspector; there is no clipboard or native action.
fn full_name_fact(label: &'static str, text: &SharedString, palette: Palette) -> Div {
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
