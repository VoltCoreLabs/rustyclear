use gpui::{Div, ParentElement, Styled, div};

use crate::theme::{ColorRole as C, Palette, Radius, Spacing, TextStyle};

use super::super::{EvidenceCoverageStatus, EvidenceOriginReason, notice, section};
use super::MsiCoverageData;

const MSI_COVERAGE_LIMIT: usize = 4;

/// Actual bounded index coverage per recorded context, including a context-free
/// reason if the selected scan was not qualified. Never a system-wide total.
pub fn msi_coverage_panel(rows: &[MsiCoverageData], palette: Palette) -> Div {
    let panel = section("Покрытие индекса MSI", palette)
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child(
            "Сведения относятся только к разрешённым контекстам и ограниченной проверке регистраций Windows Installer. Число записей не является числом файлов или доказательством полного покрытия системы.",
        )));
    if rows.is_empty() {
        return panel.child(
            TextStyle::Body.apply(
                div()
                    .whitespace_normal()
                    .child("Сведения о покрытии MSI ещё не получены."),
            ),
        );
    }
    let panel = panel.children(rows.iter().take(MSI_COVERAGE_LIMIT).map(|row| {
        let context = row.context.map_or("Сведения без конкретного контекста", |context| context.label());
        let mut line = div()
            .min_w_0()
            .flex()
            .flex_col()
            .gap(Spacing::S4.px())
            .rounded(Radius::Small.px())
            .p(Spacing::S8.px())
            .bg(palette.color(C::SurfaceSubtle))
            .child(TextStyle::BodyEmphasis.apply(div().whitespace_normal().child(context)))
            .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(row.status.color())).child(row.status.label())))
            .child(TextStyle::Body.apply(div().whitespace_normal().child(reason_label(row.reason))));
        if row.status != EvidenceCoverageStatus::NotRun {
            line = line.child(TextStyle::Caption.apply(div().whitespace_normal().child(format!(
                "Индексировано: {} · связанных с выбранной регистрацией: {} · принято компонентов: {} · вызовов API: {} · проблем: {}",
                row.indexed, row.matched, row.emitted, row.api_attempts, row.issues,
            ))));
        }
        if row.known_clients_limited {
            line = line.child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::Warning)).child(
                "Сопоставление известных клиентов ограничено доступными локальными регистрациями. Остальные клиенты могут остаться неизвестными.",
            )));
        }
        line
    }));
    if rows.len() > MSI_COVERAGE_LIMIT {
        panel.child(notice(
            "Покрытие отображено частично",
            format!(
                "Показано {} из {} записей покрытия.",
                MSI_COVERAGE_LIMIT,
                rows.len()
            ),
            true,
            palette,
        ))
    } else {
        panel
    }
}

fn reason_label(reason: EvidenceOriginReason) -> &'static str {
    match reason {
        EvidenceOriginReason::Completed => "Проверка заданного контекста MSI завершена.",
        EvidenceOriginReason::NoMatchingReference => {
            "Совпадающие регистрации выбранного приложения не получены в проверенной области. Это не означает отсутствия компонентов вне неё."
        }
        EvidenceOriginReason::NoExactAnchor => {
            "Точная выбранная регистрация MSI не подтверждена для индексирования."
        }
        EvidenceOriginReason::ScopeUnavailable => "Не удалось подтвердить допустимый контекст MSI.",
        EvidenceOriginReason::ReferenceMismatch => {
            "Проверяемая регистрация не соответствует подтверждённой выбранной регистрации."
        }
        EvidenceOriginReason::AccessDenied => {
            "Не получен доступ к обязательной части проверки MSI."
        }
        EvidenceOriginReason::Changed => "Регистрационные сведения изменились во время проверки.",
        EvidenceOriginReason::Limit => "Достигнут установленный предел проверки MSI.",
        EvidenceOriginReason::Unsupported => "Этот способ проверки MSI недоступен в текущей среде.",
        EvidenceOriginReason::Invalidated => {
            "Точная регистрационная привязка утратила актуальность. Результат не подтверждён."
        }
        EvidenceOriginReason::Cancelled => "Проверка MSI отменена.",
        EvidenceOriginReason::NotRequested => "Проверка контекста MSI не запрашивалась.",
    }
}
