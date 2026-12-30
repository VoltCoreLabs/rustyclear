//! Read-only analysis of a single explicitly selected saved observation.
//! No live disk usage, semantic classification, ownership or cleanup authority.
mod summary;
mod table;

pub use summary::{
    disk_analysis_summary_panel, disk_analysis_unavailable_panel, disk_branch_detail_panel,
    disk_file_detail_panel,
};
pub use table::{
    disk_branch_row, disk_branch_table, disk_choice_row, disk_choice_table, disk_file_row,
    disk_file_table,
};

use crate::{
    assets::{IconName, IconSize, icon},
    components::{
        evidence::{EvidenceCoverageRow, evidence_coverage},
        snapshots::SnapshotHeaderData,
    },
    theme::{ColorRole as C, Palette, Radius, Spacing, TextStyle},
};
use gpui::{Div, ElementId, ParentElement, SharedString, Styled, div};
use unicode_segmentation::UnicodeSegmentation;

pub const DISK_ROW_LIMIT: usize = 5000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiskMetricData {
    pub known_ids: u32,
    pub unknown_ids: u32,
    pub known_bytes: u128,
}
impl DiskMetricData {
    fn known_label(self) -> SharedString {
        if self.known_ids == 0 {
            "Не определено".into()
        } else {
            bytes_label(self.known_bytes)
        }
    }
    fn valid(self, ids: u32) -> bool {
        self.known_ids.checked_add(self.unknown_ids) == Some(ids)
            && self.known_bytes <= u128::from(self.known_ids) * u128::from(u64::MAX)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiskTotalsData {
    pub file_rows: u32,
    pub physical_ids: u32,
    pub multi_link_ids: u32,
    pub logical: DiskMetricData,
    pub allocated: DiskMetricData,
}
impl DiskTotalsData {
    fn valid(self) -> bool {
        self.file_rows as usize <= DISK_ROW_LIMIT
            && self.physical_ids <= self.file_rows
            && (self.physical_ids == 0) == (self.file_rows == 0)
            && self.multi_link_ids <= self.physical_ids
            && self.logical.valid(self.physical_ids)
            && self.allocated.valid(self.physical_ids)
    }
}
#[derive(Clone, Copy)]
pub struct DiskRowCountsData {
    pub file_rows: u32,
    pub directory_rows: u32,
    pub excluded_registry: u32,
    pub excluded_shortcut: u32,
    pub excluded_unsupported: u32,
}
#[derive(Clone)]
pub struct DiskBranchData {
    pub key: ElementId,
    pub label: Option<SharedString>,
    pub totals: DiskTotalsData,
}
#[derive(Clone)]
pub struct DiskFileData {
    pub key: ElementId,
    pub label: Option<SharedString>,
    pub branch: SharedString,
    pub logical_bytes: Option<u64>,
    pub allocated_bytes: Option<u64>,
    pub link_count: u32,
}
#[derive(Clone)]
pub struct DiskObservationData {
    pub root_label: Option<SharedString>,
    pub origin: SharedString,
    pub totals: DiskTotalsData,
    pub root_files: DiskTotalsData,
    pub branches: Vec<DiskBranchData>,
    pub ambiguous: DiskTotalsData,
    pub unclassified: DiskTotalsData,
    pub outside_qualified_scope: DiskTotalsData,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiskUnavailableReason {
    NoOrdinaryRows,
    RootUnavailable,
}

/// The selected source is a real historical observation, not current filesystem
/// state. No A/B roles or automatic source selection are shown here.
pub fn disk_source_panel(data: &SnapshotHeaderData, palette: Palette) -> Div {
    let panel = section("Выбранное сохранённое наблюдение", palette)
        .child(fact("Запись", data.title.clone(), palette))
        .child(fact("Источник регистрации", data.primary.clone(), palette))
        .child(fact(
            "Прежнее наблюдение приложения",
            data.observed_at.clone(),
            palette,
        ))
        .child(fact(
            "Начало прежнего чтения",
            data.started_at.clone(),
            palette,
        ))
        .child(fact(
            "Окончание прежнего чтения",
            data.finished_at.clone(),
            palette,
        ))
        .child(fact("Ревизия плана", data.plan_revision.clone(), palette))
        .child(fact("Записано строк", data.row_count.to_string(), palette))
        .child(fact(
            "Режим прежнего наблюдения",
            data.mode.clone().unwrap_or_else(|| "Не сохранён".into()),
            palette,
        ))
        .child(fact(
            "Файловая область",
            data.file_scope
                .clone()
                .unwrap_or_else(|| "Не сохранена".into()),
            palette,
        ));
    if data.mode.is_none() || data.file_scope.is_none() {
        panel.child(notice("Исторический формат","Обязательная область наблюдения не подтверждена; недостающие данные не реконструируются.",true,palette))
    } else {
        panel.child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child("Только прежнее сохранённое наблюдение. Это не текущее чтение диска и не резервная копия.")))
    }
}

pub fn disk_analysis_consent_panel(palette: Palette) -> Div {
    section("Анализ сохранённого наблюдения",palette)
        .child(notice("Только одна выбранная запись текущего пользователя","После отдельного выбора и запуска анализируются сохранённые метаданные того же приложения и собственной области. Новые чтения источников регистрации, дисков, файлов, реестра или содержимого не выполняются. Текущая обычная область пользователя проверяется до и после допуска исторических данных. Для сверки сохранённой привязки используются только уже записанные строки; новых чтений источников Windows нет.",false,palette))
        .child(TextStyle::Body.apply(div().whitespace_normal().child("Обрабатывается одна ограниченная запись до 5000 строк, до 4 194 304 единиц UTF-16 записанных путей, ключей и имён и до 40 МиБ обычных записей объектов, фактов и зависимостей графа; дополнительные сохранённые сведения ограничиваются и проверяются отдельно. Срок 20 с кооперативно, с возможной отменой; завершение не гарантируется точно к этому сроку. Известные размеры считаются по записанным физическим идентичностям, а не по числу путей. Обычные записанные файлы и подтверждённые ветви группируются по записанному корню; ярлыки, реестр и неподдерживаемые строки исключаются отдельно. Неоднозначные, неподтверждённые и нераспределённые сведения показаны отдельно.")))
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child("Это не занятость диска, не полный размер каталога, не семантический анализ кеша или документов и не оценка освобождаемого места. Текущие файлы, владение и возможность очистки не подтверждаются. Очистка, восстановление, удаление и другие системные действия не выполняются.")))
}

pub fn disk_coverage_panel(rows: &[EvidenceCoverageRow], palette: Palette) -> Div {
    let panel=section("Историческое покрытие наблюдения",palette)
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child("Только покрытие выбранной сохранённой записи; счётчики разных источников и областей не суммируются. Даже завершённый обход не доказывает текущую полноту или отсутствие иных файлов.")));
    if rows.is_empty() {
        panel.child(notice(
            "Покрытие не сохранено",
            "Недостающие сведения не заменяются фиктивными нулями.",
            true,
            palette,
        ))
    } else {
        panel.child(evidence_coverage(rows, palette))
    }
}

fn bytes_label(bytes: u128) -> SharedString {
    // Exact bytes are always retained; binary units are a readable approximation.
    const UNITS: [&str; 7] = ["Б", "КиБ", "МиБ", "ГиБ", "ТиБ", "ПиБ", "ЭиБ"];
    let mut unit = 0usize;
    let mut divisor = 1u128;
    while unit + 1 < UNITS.len() && bytes / divisor >= 1024 {
        divisor *= 1024;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} Б").into()
    } else {
        let whole = bytes / divisor;
        let tenth = (bytes % divisor) * 10 / divisor;
        format!("{whole},{tenth} {} ({bytes} Б)", UNITS[unit]).into()
    }
}
fn optional_size(value: Option<u64>) -> SharedString {
    value.map_or_else(
        || "Не определено".into(),
        |bytes| bytes_label(u128::from(bytes)),
    )
}

fn label_safe(value: &str) -> bool {
    !value.is_empty()&&value.encode_utf16().count()<=4096&&!value.to_ascii_lowercase().contains("s-1-")&&value.chars().all(|c|!c.is_control()&&!matches!(c,'\u{061c}'|'\u{200e}'|'\u{200f}'|'\u{2028}'..='\u{202e}'|'\u{2066}'..='\u{2069}'))
}
fn relative_label_safe(value: &str) -> bool {
    label_safe(value)
        && !value.starts_with('\\')
        && !value.starts_with('/')
        && !value.contains(':')
        && !value
            .split(['\\', '/'])
            .any(|part| matches!(part, "." | ".."))
}
fn relative_label(value: Option<&SharedString>) -> Option<&SharedString> {
    value.filter(|value| relative_label_safe(value.as_ref()))
}
fn label_or_unknown(value: Option<&SharedString>) -> SharedString {
    relative_label(value)
        .cloned()
        .unwrap_or_else(|| "Метка не отображается".into())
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
