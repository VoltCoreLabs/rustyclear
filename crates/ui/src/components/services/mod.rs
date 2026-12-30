//! Explicit bounded local SCM metadata only, never service control or owner
//! attribution. The ordinary screen owns consent, requests and current scope.

mod detail;
mod table;

pub use detail::{
    ServiceAccount, ServiceConfigData, ServiceConfigObservationData, ServiceConfigStatus,
    ServiceStartup, service_config_consent_panel, service_config_report_panel,
    service_selected_panel,
};
pub use table::{service_row, service_table};

use gpui::{Div, ElementId, ParentElement, SharedString, Styled, div};
use unicode_segmentation::UnicodeSegmentation;

use crate::{
    assets::{IconName, IconSize, icon},
    theme::{ColorRole as C, Palette, Radius, Spacing, TextStyle},
};

pub const SERVICE_ROW_LIMIT: usize = 5000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceKind {
    OwnProcess,
    SharedProcess,
}
impl ServiceKind {
    pub const fn label(self) -> &'static str {
        match self {
            Self::OwnProcess => "Собственный процесс (Win32)",
            Self::SharedProcess => "Общий процесс (Win32)",
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceState {
    Stopped,
    StartPending,
    StopPending,
    Running,
    ContinuePending,
    PausePending,
    Paused,
}
impl ServiceState {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Stopped => "Остановлена",
            Self::StartPending => "Запуск ожидается",
            Self::StopPending => "Остановка ожидается",
            Self::Running => "Работает",
            Self::ContinuePending => "Продолжение ожидается",
            Self::PausePending => "Пауза ожидается",
            Self::Paused => "На паузе",
        }
    }
    const fn role(self) -> C {
        match self {
            Self::Running => C::Info,
            Self::Stopped | Self::Paused => C::TextSecondary,
            _ => C::Warning,
        }
    }
}

#[derive(Clone)]
pub struct ServiceRowData {
    /// A stable local presentation identity; never raw SCM key or PID.
    pub key: ElementId,
    pub service_key: SharedString,
    pub display_name: Option<SharedString>,
    pub kind: ServiceKind,
    pub state: ServiceState,
}
impl ServiceRowData {
    fn safe_key(&self) -> Option<&SharedString> {
        key_safe(self.service_key.as_ref()).then_some(&self.service_key)
    }
    fn safe_display(&self) -> Option<&SharedString> {
        self.display_name
            .as_ref()
            .filter(|name| display_safe(name.as_ref()))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceCatalogueStatus {
    Complete,
    Partial,
    Truncated,
    Unavailable,
    AccessDenied,
    Cancelled,
    OwnerChanged,
    Unsupported,
    InvalidMetadata,
    Limit,
}
impl ServiceCatalogueStatus {
    const fn message(self) -> (&'static str, &'static str, bool) {
        match self {
            Self::Complete => (
                "Ограниченный каталог завершён",
                "Завершён поддерживаемый обход SCM; это не подтверждает наличие всех служб компьютера или отсутствие исключённых типов.",
                false,
            ),
            Self::Partial => (
                "Получены частичные сведения",
                "Часть записей недоступна, пропущена или неоднозначна; это не полный список служб.",
                true,
            ),
            Self::Truncated => (
                "Достигнут предел каталога",
                "Сохранена только ограниченная часть наблюдения; другие записи могли не попасть в выборку.",
                true,
            ),
            Self::Unavailable => (
                "Каталог недоступен",
                "Пригодное наблюдение не получено; это не означает отсутствие служб.",
                true,
            ),
            Self::AccessDenied => (
                "Отказано в доступе",
                "Чтение SCM в выбранной области не подтверждено; повышение прав не выполняется.",
                true,
            ),
            Self::Cancelled => (
                "Чтение отменено",
                "Пригодный новый каталог не принят; отсутствие строк не означает отсутствие служб.",
                true,
            ),
            Self::OwnerChanged => (
                "Изменилась область текущего пользователя",
                "Результат не принят, прежние сведения другой области не отображаются.",
                true,
            ),
            Self::Unsupported => (
                "Способ чтения недоступен",
                "Текущая среда не предоставляет поддерживаемый способ чтения.",
                true,
            ),
            Self::InvalidMetadata => (
                "Некорректные данные каталога",
                "Результат не прошёл обязательную проверку и не принят.",
                true,
            ),
            Self::Limit => (
                "Достигнут предел чтения",
                "Пригодное подтверждённое наблюдение не получено.",
                true,
            ),
        }
    }
}

#[derive(Clone)]
pub struct ServiceCatalogueData {
    pub status: ServiceCatalogueStatus,
    pub started_at: Option<SharedString>,
    pub finished_at: Option<SharedString>,
    pub enum_calls: u8,
    pub examined: u32,
    pub emitted: u32,
    pub skipped: u32,
    pub ambiguous: u32,
    pub discarded: u32,
    pub display_unavailable: u32,
    pub issues: u32,
    pub exhausted: bool,
}

/// First scan and refresh require the owner's separate actual Start action.
pub fn service_catalogue_consent_panel(palette: Palette) -> Div {
    section("Чтение каталога служб",palette)
        .child(notice("Только локальный SCM, только чтение", "После отдельного запроса перечисляются обычные службы Win32 компьютера: собственный и общий процесс. Драйверы, пользовательские экземпляры служб, интерактивные и неизвестные типы исключаются до копирования их имён. Поддерживаются только безопасные точные ключи службы; пригодное отображаемое имя может отсутствовать.",false,palette))
        .child(TextStyle::Body.apply(div().whitespace_normal().child("До 5000 просмотренных записей, 16 попыток перечисления SCM с фиксированным буфером 256 КиБ на вызов и 20 с кооперативно, включая повторную проверку текущей области. Ответ Windows может задержать завершение. Отображаются фактический тип и состояние при наблюдении, не текущее непрерывное состояние. Неоднозначные повторяющиеся ключи исключаются целыми группами; записи не выбираются по догадке.")))
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child("Никакого автоматического чтения при запуске программы. Результат только в памяти текущей области и сеанса; PID, команды, пути, имена учётных записей и зависимости в каталоге не сохраняются и не отображаются. Конфигурация выбранной службы читается только отдельным запросом. Запуск, остановка, отключение, изменение или удаление служб недоступны; принадлежность приложению и защита не подтверждаются.")))
}

pub fn service_catalogue_coverage_panel(data: &ServiceCatalogueData, palette: Palette) -> Div {
    let (title, detail, warning) = if data.enum_calls == 0
        && matches!(
            data.status,
            ServiceCatalogueStatus::Complete
                | ServiceCatalogueStatus::Partial
                | ServiceCatalogueStatus::Truncated
        ) {
        (
            "Наблюдение не подтверждено",
            "Нет фактического перечисления для предоставленного статуса.",
            true,
        )
    } else {
        data.status.message()
    };
    let panel = section("Покрытие каталога SCM", palette)
        .child(notice(title, detail, warning, palette))
        .child(
            TextStyle::Caption.apply(div().whitespace_normal().child(format!(
                    "Начало: {} · Окончание: {}",
                    data.started_at
                        .as_ref()
                        .map_or("не зафиксировано", |v| v.as_ref()),
                    data.finished_at
                        .as_ref()
                        .map_or("не зафиксировано", |v| v.as_ref())
                ))),
        );
    if data.enum_calls == 0 {
        return panel
            .child(fact("Попыток перечисления SCM", "0", palette))
            .child(fact(
                "Записано проблем до перечисления",
                data.issues.to_string(),
                palette,
            ))
            .child(notice(
                "Перечисление не выполнялось",
                "Покрытие источника не получено; отсутствие строк не означает отсутствие служб.",
                true,
                palette,
            ));
    }
    panel.child(TextStyle::Body.apply(div().whitespace_normal().child(format!("Попыток перечисления: {} · просмотрено: {} · принято: {} · пропущено: {}",data.enum_calls,data.examined,data.emitted,data.skipped))))
        .child(TextStyle::Caption.apply(div().whitespace_normal().child(format!("Записей в неоднозначных группах: {} · отброшено после проверки: {} · недоступных отображаемых имён: {} · проблем: {}",data.ambiguous,data.discarded,data.display_unavailable,data.issues))))
        .child(fact("Обход источника",if data.exhausted{"Завершён в ограниченной области"}else{"Завершение обхода не подтверждено"},palette))
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child("Счётчики относятся к этому наблюдению, а не ко всем службам компьютера. Недоступные отображаемые имена — часть принятых/отброшенных записей, не дополнительные службы. Типы вне поддерживаемой области не проверены. Известная регистрация SCM не доказывает текущую работу, владельца или возможность управления.")))
}

// A defensive presentation boundary matching the domain's strict safe label
// policy. The owner still verifies each actual request against the live session.
fn key_safe(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 256
        && key.bytes().any(|b| b.is_ascii_alphanumeric())
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
        && !key.starts_with('.')
        && !key.ends_with('.')
        && !key.to_ascii_lowercase().contains("s-1-")
}
fn label_safe(label: &str, max_units: usize) -> bool {
    !label.trim().is_empty()&&label.encode_utf16().count()<=max_units&&!label.to_ascii_lowercase().contains("s-1-")
        &&label.chars().all(|c|!c.is_control()&&!matches!(c,'\u{061c}'|'\u{200e}'|'\u{200f}'|'\u{2028}'..='\u{202e}'|'\u{2066}'..='\u{2069}'))
}
fn display_safe(label: &str) -> bool {
    label_safe(label, 256)
        && !label.contains(r"\")
        && !label.contains("//")
        && !label
            .as_bytes()
            .windows(3)
            .any(|w| w[0].is_ascii_alphabetic() && w[1] == b':' && matches!(w[2], b'\\' | b'/'))
}
fn binary_leaf_safe(leaf: &str) -> bool {
    if !label_safe(leaf, 255)
        || leaf.len() <= 4
        || !leaf.to_ascii_lowercase().ends_with(".exe")
        || matches!(leaf.chars().last(), Some('.' | ' '))
        || leaf.chars().any(|c| {
            matches!(
                c,
                '/' | '\\' | ':' | '%' | '~' | '"' | '*' | '?' | '<' | '>' | '|'
            )
        })
    {
        return false;
    }
    let upper = leaf.to_ascii_uppercase();
    let stem = upper.split('.').next().unwrap_or("").trim_end_matches(' ');
    if matches!(stem, "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$") {
        return false;
    }
    !["COM", "LPT"].into_iter().any(|prefix| {
        stem.strip_prefix(prefix).is_some_and(|suffix| {
            matches!(
                suffix,
                "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
            )
        })
    })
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
                    .whitespace_normal()
                    .text_color(palette.color(C::TextSecondary))
                    .child(label),
            ),
        )
        .child(TextStyle::Body.apply(div().whitespace_normal().child(value.into())))
}
fn exact_fact(label: &'static str, value: Option<&SharedString>, palette: Palette) -> Div {
    let Some(value) = value else {
        return fact(label, "Не отображается", palette);
    };
    let mut parts = Vec::new();
    let mut part = String::new();
    for (index, grapheme) in value.as_ref().graphemes(true).enumerate() {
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
                .children(parts.into_iter().map(|value| {
                    TextStyle::Technical.apply(div().flex_none().whitespace_normal().child(value))
                })),
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn presentation_never_substitutes_raw_service_references() {
        assert!(key_safe("Synthetic_Service"));
        assert!(!key_safe("Synthetic_S-1-0"));
        assert!(!label_safe("Synthetic\u{202e} label", 256));
        assert!(binary_leaf_safe("Synthetic.exe"));
        assert!(!binary_leaf_safe(r"C:\Private\Synthetic.exe"));
        assert!(!binary_leaf_safe("Synthetic.exe -arg"));
        assert!(!display_safe(r"Name C:\Users\Other"));
        assert!(!display_safe(r"\\server\Share"));
        assert!(display_safe("Normal Service / Adapter"));
        for invalid in ["CON.exe", "NUL .exe", "COM¹.exe", "LPT9.exe", "CONIN$.exe"] {
            assert!(!binary_leaf_safe(invalid));
        }
    }
}
