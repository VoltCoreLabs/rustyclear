use super::{notice, section};
use crate::theme::{ColorRole as C, Palette, Radius, Spacing, TextStyle};
use gpui::{Div, ParentElement, SharedString, Styled, div};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvidenceCoverageStatus {
    Complete,
    Partial,
    Unavailable,
    Cancelled,
    Truncated,
    NotRun,
}

impl EvidenceCoverageStatus {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Complete => "Обход завершён",
            Self::Partial => "Частично",
            Self::Unavailable => "Недоступен",
            Self::Cancelled => "Отменён",
            Self::Truncated => "Достигнут лимит",
            Self::NotRun => "Не проверен",
        }
    }

    pub(super) fn color(self) -> C {
        match self {
            Self::Complete => C::Info,
            Self::NotRun => C::TextSecondary,
            Self::Partial | Self::Unavailable | Self::Cancelled | Self::Truncated => C::Warning,
        }
    }
}

/// Closed, redacted outcome supplied by the actual origin probe. This is not
/// inferred from empty/zero counters or a generic unavailable status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvidenceOriginReason {
    Completed,
    NoMatchingReference,
    NoExactAnchor,
    ScopeUnavailable,
    ReferenceMismatch,
    AccessDenied,
    Changed,
    Limit,
    Unsupported,
    Invalidated,
    Cancelled,
    NotRequested,
}

impl EvidenceOriginReason {
    const fn label(self) -> &'static str {
        match self {
            Self::Completed => "Проверка выбранного источника завершена.",
            Self::NoMatchingReference => {
                "Совпадающая точная ссылка в проверенной области не найдена. Это не отсутствие иных объектов или ссылок."
            }
            Self::NoExactAnchor => {
                "Нет подтверждённой точной привязки для чтения. Полный поиск в источнике не выполнялся."
            }
            Self::ScopeUnavailable => "Не удалось подтвердить допустимую область чтения.",
            Self::ReferenceMismatch => "Проверяемая ссылка не совпала с подтверждённой привязкой.",
            Self::AccessDenied => "Не получен доступ к обязательной части проверки.",
            Self::Changed => "Сведения изменились во время проверки.",
            Self::Limit => "Достигнут установленный предел проверки.",
            Self::Unsupported => "Этот способ проверки недоступен в текущей среде.",
            Self::Invalidated => "Привязка утратила актуальность. Результат не подтверждён.",
            Self::Cancelled => "Проверка отменена.",
            Self::NotRequested => "Источник не запрашивался; чтение не выполнялось.",
        }
    }
}

#[derive(Clone)]
pub struct EvidenceCoverageRow {
    pub source: SharedString,
    pub status: EvidenceCoverageStatus,
    pub observed: u32,
    pub emitted: u32,
    pub skipped: u32,
    pub issues: u32,
    /// None for older aggregate coverage without an actual recorded reason.
    pub reason: Option<EvidenceOriginReason>,
    /// Only actual recorded proof-read counters; never raw values or contents.
    pub raw_value_reads: Option<u32>,
    pub raw_bytes_read: Option<u64>,
    /// Actual bounded file-link proof reads, independent of registry value
    /// reads and candidate counts. May include revalidation of the same link.
    pub link_reads: Option<u32>,
    pub link_bytes_read: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvidenceScanState {
    Idle,
    Preparing,
    Scanning {
        observed: Option<u32>,
    },
    Cancelling,
    Saving,
    Cancelled,
    Denied,
    Error,
    Invalidated,
    Ready {
        candidate_count: usize,
        partial: bool,
    },
}

/// No fabricated percentage; "complete" describes only the scoped pass.
pub fn evidence_scan_status(state: EvidenceScanState, palette: Palette) -> Div {
    let (title, detail, warning): (&'static str, SharedString, bool) = match state {
        EvidenceScanState::Idle => (
            "Поиск ещё не выполнялся",
            "Просмотрите выбранную область и запустите чтение отдельно. Сведения об объектах ещё не получены.".into(),
            false,
        ),
        EvidenceScanState::Preparing => (
            "Проверяем актуальность области",
            "Сопоставляем сохранённый план и выбранное приложение. Чтение объектов ещё не началось.".into(),
            false,
        ),
        EvidenceScanState::Scanning { observed } => (
            "Проверяем выбранную область",
            observed.map_or_else(
                || "Читаются только разрешённые источники. Итог пока не получен.".into(),
                |count| format!("Просмотрено записей: {count}. Итог пока не получен.").into(),
            ),
            false,
        ),
        EvidenceScanState::Cancelling => (
            "Отменяем проверку",
            "Ожидаем завершения текущего чтения. Отменённая попытка не подтверждает полноту результатов.".into(),
            true,
        ),
        EvidenceScanState::Saving => (
            "Сохраняем результат проверки",
            "Чтение завершено. Ожидаем подтверждения локальной записи; уже начатая транзакция не отменяется.".into(),
            false,
        ),
        EvidenceScanState::Cancelled => (
            "Проверка отменена",
            "Актуальный результат не подтверждён. Отмена не означает, что объектов нет.".into(),
            true,
        ),
        EvidenceScanState::Denied => (
            "Проверка недоступна",
            "Не подтверждены обязательные условия выбранного приложения и области. Новое чтение не разрешено.".into(),
            true,
        ),
        EvidenceScanState::Error => (
            "Не удалось выполнить проверку",
            "Достоверный результат не получен. Отсутствие результата не означает отсутствие объектов.".into(),
            true,
        ),
        EvidenceScanState::Invalidated => (
            "Результат устарел",
            "Сведения о выбранном приложении или его области изменились. Нужна новая проверка.".into(),
            true,
        ),
        EvidenceScanState::Ready { candidate_count: 0, partial: true } => (
            "Кандидаты не получены",
            "Покрытие неполное или недоступное. Нельзя считать, что в выбранной области нет связанных объектов.".into(),
            true,
        ),
        EvidenceScanState::Ready { candidate_count: 0, partial: false } => (
            "Связанные объекты не найдены",
            "В проверенной ограниченной области не обнаружены кандидаты. Это не проверка всей системы.".into(),
            false,
        ),
        EvidenceScanState::Ready { candidate_count, partial } => (
            if partial { "Получены неполные сведения" } else { "Ограниченная проверка завершена" },
            format!("Найдено кандидатов: {candidate_count}. Это сведения для проверки, не доказательство исключительной принадлежности и не разрешение на очистку.").into(),
            partial,
        ),
    };
    notice(title, detail, warning, palette)
}

/// Actual per-source counts. NotRun is distinct from a completed empty scan.
pub fn evidence_coverage(rows: &[EvidenceCoverageRow], palette: Palette) -> Div {
    let limit = 32;
    let panel = section("Покрытие источников", palette)
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child(
            "Каждая строка описывает только выбранный источник или файловую подобласть. Завершение одной проверки не доказывает покрытие других каталогов, реестра или профилей. Чтения значений реестра и файлов ярлыков учитываются отдельно; показаны только фактические счётчики, а не содержимое.",
        )));
    if rows.is_empty() {
        return panel.child(
            TextStyle::Body.apply(
                div()
                    .whitespace_normal()
                    .child("Сведения о покрытии ещё не получены."),
            ),
        );
    }
    let panel =
        panel.children(rows.iter().take(limit).map(|row| {
            let line = div()
                .min_w_0()
                .flex()
                .flex_col()
                .gap(Spacing::S4.px())
                .rounded(Radius::Small.px())
                .bg(palette.color(C::SurfaceSubtle))
                .p(Spacing::S8.px())
                .child(
                    TextStyle::BodyEmphasis
                        .apply(div().whitespace_normal().child(row.source.clone())),
                )
                .child(
                    TextStyle::Caption.apply(
                        div()
                            .text_color(palette.color(row.status.color()))
                            .whitespace_normal()
                            .child(row.status.label()),
                    ),
                );
            let mut line = line;
            if let Some(reason) = row.reason {
                line = line
                    .child(TextStyle::Body.apply(div().whitespace_normal().child(reason.label())));
            }
            if row.status != EvidenceCoverageStatus::NotRun {
                line = line.child(TextStyle::Caption.apply(div().whitespace_normal().child(
                    format!(
                        "Просмотрено: {} · принято: {} · пропущено: {} · проблем: {}",
                        row.observed, row.emitted, row.skipped, row.issues,
                    ),
                )));
            }
            if let Some(reads) = row.raw_value_reads {
                line = line.child(TextStyle::Caption.apply(div().whitespace_normal().child(
                    format!("Прочитано значений реестра для проверки ссылки: {reads}"),
                )));
            }
            if let Some(bytes) = row.raw_bytes_read {
                line = line.child(TextStyle::Caption.apply(div().whitespace_normal().child(
                    format!("Прочитано байт значений реестра для проверки ссылки: {bytes}"),
                )));
            }
            if let Some(reads) = row.link_reads {
                line = line.child(TextStyle::Caption.apply(div().whitespace_normal().child(
                    format!(
                        "Проверочных чтений файлов ярлыков (включая повторную проверку): {reads}"
                    ),
                )));
            }
            if let Some(bytes) = row.link_bytes_read {
                line = line.child(TextStyle::Caption.apply(div().whitespace_normal().child(
                    format!("Прочитано байт файлов ярлыков при проверке: {bytes}"),
                )));
            }
            line
        }));
    if rows.len() > limit {
        panel.child(notice(
            "Покрытие показано частично",
            format!("Показано {limit} из {} источников.", rows.len()),
            true,
            palette,
        ))
    } else {
        panel
    }
}
