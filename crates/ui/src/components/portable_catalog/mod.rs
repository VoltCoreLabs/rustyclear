//! Manual Portable catalogue metadata only. Selection, consent, native reads,
//! persistence and forget actions belong to the owning screen. This module
//! never treats a selected folder or EXE as installed software or a cleanup plan.

mod observation;
mod table;

pub use observation::{
    portable_observation_panel, portable_observe_failure, portable_selection_panel,
};
pub use table::{portable_catalog_row, portable_catalog_table};

use gpui::{Div, ElementId, ParentElement, SharedString, Styled, div};

use crate::{
    assets::{IconName, IconSize, icon},
    theme::{ColorRole as C, Palette, Radius, Spacing, TextStyle},
};

pub const PORTABLE_CATALOG_LIMIT: usize = 512;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PortableTargetKind {
    Folder,
    Executable,
}

impl PortableTargetKind {
    const fn label(self) -> &'static str {
        match self {
            Self::Folder => "Папка",
            Self::Executable => "Файл EXE",
        }
    }

    const fn scope(self) -> &'static str {
        match self {
            Self::Folder => {
                "Только метаданные выбранной папки и до 256 прямых элементов. Содержимое вложенных папок не обходится. Имена дочерних элементов и содержимое файлов не сохраняются."
            }
            Self::Executable => {
                "Только точный выбранный файл EXE. Родительская папка и соседние файлы не обходятся; исполняемый файл не запускается."
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PortableCoverageStatus {
    Complete,
    Partial,
    Truncated,
}

impl PortableCoverageStatus {
    const fn label(self) -> &'static str {
        match self {
            Self::Complete => "Завершено в объёме чтения",
            Self::Partial => "Частично",
            Self::Truncated => "Достигнут лимит",
        }
    }

    const fn color(self) -> C {
        match self {
            Self::Complete => C::Info,
            Self::Partial | Self::Truncated => C::Warning,
        }
    }
}

#[derive(Clone, Copy)]
pub struct PortableCoverageData {
    pub status: PortableCoverageStatus,
    pub entries_seen: u32,
    pub files: u32,
    pub directories: u32,
    pub skipped: u32,
    pub unique_files: u32,
    pub hardlinked_entries: u32,
    pub unknown_size_files: u32,
    pub issues: u32,
    /// Sum over accepted unique direct regular files, not a subtree or reclaim.
    pub logical_bytes: u64,
    pub allocated_bytes: u64,
}

impl PortableCoverageData {
    fn size_label(self, bytes: u64, detailed: bool) -> SharedString {
        if self.unique_files == 0 && self.status != PortableCoverageStatus::Complete {
            return "Не определено".into();
        }
        let human = format_bytes(bytes);
        if detailed && bytes >= 1024 {
            format!("{human} ({bytes} Б)").into()
        } else {
            human.into()
        }
    }
}

fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 7] = ["Б", "КиБ", "МиБ", "ГиБ", "ТиБ", "ПиБ", "ЭиБ"];
    let mut unit = 0usize;
    let mut divisor = 1u64;
    while unit + 1 < UNITS.len() && bytes / divisor >= 1024 {
        divisor *= 1024;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} Б")
    } else {
        let whole = bytes / divisor;
        // divisor <= 2^60; a wider integer avoids overflow for huge sizes.
        let tenth = (u128::from(bytes % divisor) * 10 / u128::from(divisor)) as u8;
        format!("{whole},{tenth} {}", UNITS[unit])
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PortableArchitecture {
    X86,
    X64,
    Arm,
    Arm64,
    Neutral,
    Unknown,
}

impl PortableArchitecture {
    const fn label(self) -> &'static str {
        match self {
            Self::X86 => "x86",
            Self::X64 => "x64",
            Self::Arm => "ARM",
            Self::Arm64 => "ARM64",
            Self::Neutral | Self::Unknown => "Не определена",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PortablePeStatus {
    NotRequested,
    Unavailable,
    NotPe,
    UnsupportedMachine,
    Observed(PortableArchitecture),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PortableObserveError {
    InvalidPath,
    ProtectedOrForeign,
    UnsafePath,
    AccessDeniedOrUnavailable,
    Missing,
    Changed,
    Cancelled,
    Limit,
    Unsupported,
}

impl PortableObserveError {
    const fn label(self) -> &'static str {
        match self {
            Self::InvalidPath => "Недопустимый путь",
            Self::ProtectedOrForeign => "Недопустимая область",
            Self::UnsafePath => "Небезопасный путь",
            Self::AccessDeniedOrUnavailable => "Метаданные недоступны",
            Self::Missing => "Выбранный объект отсутствует",
            Self::Changed => "Физическая привязка изменилась",
            Self::Cancelled => "Проверка отменена",
            Self::Limit => "Достигнут предел проверки",
            Self::Unsupported => "Проверка не поддерживается",
        }
    }

    const fn detail(self) -> &'static str {
        match self {
            Self::InvalidPath => {
                "Требуется допустимый отображаемый абсолютный локальный путь выбранного объекта."
            }
            Self::ProtectedOrForeign => {
                "Личная, защищённая, чужая или недостаточно подтверждённая область не допускается к чтению в этом режиме."
            }
            Self::UnsafePath => {
                "Не подтверждены обязательные условия безопасного пути или физической привязки."
            }
            Self::AccessDeniedOrUnavailable => {
                "Не удалось получить обязательные метаданные выбранной цели."
            }
            Self::Missing => {
                "Выбранный объект не найден при этой попытке. Это не результат удаления программ."
            }
            Self::Changed => {
                "Физическая привязка изменилась. Другой объект не принимается вместо ранее наблюдавшегося."
            }
            Self::Cancelled => "Проверка отменена. Новый результат не подтверждён.",
            Self::Limit => {
                "Достигнут установленный предел проверки; новый результат не подтверждён."
            }
            Self::Unsupported => "Этот способ проверки недоступен в текущей среде.",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PortableLatestAttempt {
    LastCheckSucceeded,
    Failed(PortableObserveError),
}

impl PortableLatestAttempt {
    const fn stale(self) -> bool {
        matches!(self, Self::Failed(_))
    }
}

/// Actual user-selected renderable path after picker; no path editor.
#[derive(Clone)]
pub struct PortableSelectionData {
    pub path: SharedString,
    pub kind: PortableTargetKind,
    pub inspect_pe: bool,
    /// Existing catalogue refresh, not a new preview-save flow.
    pub refresh: bool,
}

#[derive(Clone)]
pub struct PortableCatalogRowData {
    /// Stable local catalogue identity, not a raw path.
    pub key: ElementId,
    pub path: SharedString,
    pub kind: PortableTargetKind,
    pub drive: SharedString,
    pub coverage: PortableCoverageData,
    pub observed_at: SharedString,
    pub last_checked: SharedString,
    pub latest: PortableLatestAttempt,
}

#[derive(Clone)]
pub struct PortableObservationData {
    pub path: SharedString,
    pub kind: PortableTargetKind,
    pub drive: SharedString,
    /// Owner projection of actual physical identity qualification, no raw ID.
    pub physical_identity: SharedString,
    pub last_write: SharedString,
    pub coverage: PortableCoverageData,
    pub pe: PortablePeStatus,
    pub observed_at: SharedString,
    pub last_checked: SharedString,
    pub latest: PortableLatestAttempt,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PortableObservationView {
    Preview,
    Saved,
}

fn notice(
    title: &'static str,
    detail: impl Into<SharedString>,
    warning: bool,
    palette: Palette,
) -> Div {
    let (symbol, fg, bg) = if warning {
        (IconName::Warning, C::Warning, C::WarningSoft)
    } else {
        (IconName::Info, C::Info, C::InfoSoft)
    };
    div()
        .min_w_0()
        .flex()
        .items_start()
        .gap(Spacing::S8.px())
        .rounded(Radius::Panel.px())
        .p(Spacing::S12.px())
        .bg(palette.color(bg))
        .child(icon(symbol, IconSize::Toolbar, palette.color(fg)))
        .child(
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .flex_col()
                .gap(Spacing::S4.px())
                .child(TextStyle::BodyEmphasis.apply(div().whitespace_normal().child(title)))
                .child(TextStyle::Body.apply(div().whitespace_normal().child(detail.into()))),
        )
}

fn section(label: &'static str, palette: Palette) -> Div {
    div()
        .min_w_0()
        .flex()
        .flex_col()
        .gap(Spacing::S8.px())
        .p(Spacing::S12.px())
        .rounded(Radius::Panel.px())
        .bg(palette.color(C::Surface))
        .border_1()
        .border_color(palette.color(C::Border))
        .child(TextStyle::SectionTitle.apply(div().whitespace_normal().child(label)))
}

fn fact(label: &'static str, value: impl Into<SharedString>, palette: Palette) -> Div {
    div()
        .min_w_0()
        .flex()
        .flex_col()
        .gap(Spacing::S4.px())
        .child(
            TextStyle::Caption.apply(
                div()
                    .text_color(palette.color(C::TextSecondary))
                    .whitespace_normal()
                    .child(label),
            ),
        )
        .child(TextStyle::Body.apply(div().whitespace_normal().child(value.into())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_size_distinguishes_empty_complete_from_unknown_partial() {
        let mut coverage = PortableCoverageData {
            status: PortableCoverageStatus::Partial,
            entries_seen: 1,
            files: 0,
            directories: 0,
            skipped: 1,
            unique_files: 0,
            hardlinked_entries: 0,
            unknown_size_files: 1,
            issues: 1,
            logical_bytes: 0,
            allocated_bytes: 0,
        };
        assert_eq!(coverage.size_label(0, true).as_ref(), "Не определено");
        coverage.status = PortableCoverageStatus::Complete;
        coverage.entries_seen = 0;
        coverage.skipped = 0;
        coverage.unknown_size_files = 0;
        coverage.issues = 0;
        assert_eq!(coverage.size_label(0, true).as_ref(), "0 Б");
        assert_eq!(format_bytes(1536), "1,5 КиБ");
        assert_eq!(format_bytes(u64::MAX), "15,9 ЭиБ");
    }
}
