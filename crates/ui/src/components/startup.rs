//! Explicit bounded current-own Run/RunOnce metadata. The owner screen handles
//! consent, worker requests, selection and current generation. No commands,
//! startup state, native selectors, persistence, clipboard or actions here.
use gpui::{
    App, Div, ElementId, ParentElement, ScrollHandle, SharedString, Stateful, Styled,
    UniformListScrollHandle, Window, div,
};
use std::ops::Range;

use super::snapshots::table::{CellData, RowState, TableSpec, selectable_row, virtual_table};
use crate::{
    assets::{IconName, IconSize, icon},
    theme::{ColorRole as C, Palette, Radius, Spacing, TextStyle},
};

const MAX_PER_SOURCE: u16 = 512;
const MAX_CALLS_PER_SOURCE: u16 = 513;
const MAX_ROWS: usize = 2 * MAX_PER_SOURCE as usize;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartupSource {
    Run,
    RunOnce,
}
impl StartupSource {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Run => "Run",
            Self::RunOnce => "RunOnce",
        }
    }
}

#[derive(Clone)]
pub enum StartupValueName {
    Default,
    Named(SharedString),
    NamedWithheld,
}
#[derive(Clone)]
pub struct StartupRowData {
    /// Neutral report-local ID, not a value name or native registry selector.
    pub key: ElementId,
    pub source: StartupSource,
    pub ordinal: u16,
    pub name: StartupValueName,
    pub value_type: u32,
    pub byte_count: u32,
}

// Exact defensive display subset matching the Domain guard. It is not a
// guarantee that even a well-formed literal name contains no personal text.
fn label_safe(label: &str) -> bool {
    if label.is_empty()
        || label.len() > 256
        || label.trim() != label
        || !label.bytes().any(|b| b.is_ascii_alphanumeric())
        || !label.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b' ' | b'.' | b'_' | b'-' | b'(' | b')')
        })
    {
        return false;
    }
    let lower = label.to_ascii_lowercase();
    ![
        "s-1-",
        "credential",
        "token",
        "password",
        "secret",
        "apikey",
        "api_key",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
}
impl StartupValueName {
    fn safe_named(&self) -> Option<&SharedString> {
        match self {
            Self::Named(label) if label_safe(label.as_ref()) => Some(label),
            _ => None,
        }
    }
    fn display(&self) -> (SharedString, C) {
        match self {
            Self::Default => ("Без имени (по умолчанию)".into(), C::TextSecondary),
            _ => self.safe_named().map_or_else(
                || ("Имя скрыто".into(), C::TextSecondary),
                |name| (name.clone(), C::Text),
            ),
        }
    }
}
fn type_label(code: u32) -> SharedString {
    let name = match code {
        0 => "REG_NONE",
        1 => "REG_SZ",
        2 => "REG_EXPAND_SZ",
        3 => "REG_BINARY",
        4 => "REG_DWORD",
        5 => "REG_DWORD_BIG_ENDIAN",
        6 => "REG_LINK",
        7 => "REG_MULTI_SZ",
        8 => "REG_RESOURCE_LIST",
        9 => "REG_FULL_RESOURCE_DESCRIPTOR",
        10 => "REG_RESOURCE_REQUIREMENTS_LIST",
        11 => "REG_QWORD",
        _ => "Неизвестный тип",
    };
    format!("{name} ({code})").into()
}

static TABLE: TableSpec = TableSpec {
    horizontal_id: "startup-catalogue-horizontal",
    list_id: "startup-catalogue-list",
    limit: MAX_ROWS,
    columns: &[
        (270., "Имя значения"),
        (100., "Источник"),
        (240., "Тип реестра"),
        (140., "Размер данных, Б"),
        (115., "Индекс"),
    ],
    empty_title: "В текущем представлении нет строк автозагрузки",
    empty_detail: "Это может быть пустая принятая выборка или результат фильтра. Смотрите фактическое состояние каждого из двух источников. Не проверялись другие механизмы автозагрузки, наличие или запуск программ.",
};

pub fn startup_table(
    count: usize,
    scroll: UniformListScrollHandle,
    horizontal: ScrollHandle,
    processor: impl Fn(Range<usize>, &mut Window, &mut App) -> Vec<Stateful<Div>> + 'static,
    palette: Palette,
) -> Div {
    virtual_table(&TABLE, count, scroll, horizontal, processor, palette)
}

/// Inspect-only virtual row. Unsafe names are never supplied to a text cell
/// or tooltip, and source/ordinal never authorize a native lookup.
pub fn startup_row(
    data: &StartupRowData,
    index: usize,
    focused: bool,
    selected: bool,
    palette: Palette,
    interactive: bool,
    on_inspect: impl Fn(usize, &mut Window, &mut App) + 'static,
) -> Stateful<Div> {
    let (name, role) = data.name.display();
    let ordinal_valid = data.ordinal < MAX_PER_SOURCE;
    selectable_row(
        &TABLE,
        data.key.clone(),
        index,
        RowState {
            focused,
            selected,
            interactive: interactive && ordinal_valid,
        },
        vec![
            CellData::role(name, role),
            CellData::text(data.source.label()),
            CellData::text(type_label(data.value_type)),
            CellData::text(data.byte_count.to_string()),
            if ordinal_valid {
                CellData::number(usize::from(data.ordinal))
            } else {
                CellData::role("Не подтверждён", C::Warning)
            },
        ],
        palette,
        on_inspect,
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartupSourceStatus {
    NotRun,
    Complete,
    Absent,
    Partial,
    Truncated,
    Unavailable,
    AccessDenied,
    UnsafeOrUnavailable,
    Changed,
    NotRunLimit,
    Limit,
    InvalidMetadata,
    Cancelled,
    OwnerChanged,
}
impl StartupSourceStatus {
    fn usable(self) -> bool {
        matches!(
            self,
            Self::Complete | Self::Absent | Self::Partial | Self::Truncated
        )
    }
    fn message(self) -> (&'static str, &'static str, bool) {
        match self {
            Self::NotRun => (
                "Не проверялся",
                "Перечисление этого источника не выполнялось.",
                true,
            ),
            Self::Complete => (
                "Ограниченный обход завершён",
                "Действительная конечная отметка перечисления и согласованный повторный счётчик значений этого ключа. Это не текущее непрерывное состояние; скрытые имена могут присутствовать.",
                false,
            ),
            Self::Absent => (
                "Выбранный ключ отсутствовал при проверке",
                "Повторно подтверждено отсутствие точного дочернего ключа в проверенной области. Значения этого ключа не перечислялись. Это не отсутствие других механизмов автозагрузки.",
                false,
            ),
            Self::Partial => (
                "Частичная выборка",
                "Часть фактических метаданных пропущена или неоднозначна; полученные строки не доказывают полноту источника.",
                true,
            ),
            Self::Truncated => (
                "Достигнут предел выборки",
                "Приняты только ограниченные метаданные; завершение перечисления не подтверждено.",
                true,
            ),
            Self::Unavailable => (
                "Источник недоступен",
                "Пригодное подтверждённое наблюдение не получено; это не подтверждает отсутствие ключа или значений.",
                true,
            ),
            Self::AccessDenied => (
                "Отказано в доступе",
                "Чтение обязательной части выбранного источника не подтверждено; повышение прав не выполняется.",
                true,
            ),
            Self::UnsafeOrUnavailable => (
                "Не подтверждена безопасная область",
                "Нельзя подтвердить допустимость точной цепочки ключей или её доступность. Другие пути не читаются.",
                true,
            ),
            Self::Changed => (
                "Источник изменился или не совпал",
                "Повторная проверка не подтвердила состояние или привязку ключа. Строки этого источника не приняты.",
                true,
            ),
            Self::NotRunLimit => (
                "Источник не проверялся из-за предела",
                "Бюджет чтения исчерпан до перечисления этого источника; его отсутствие не установлено.",
                true,
            ),
            Self::Limit => (
                "Достигнут предел без пригодного результата",
                "Наблюдение источника не принято; отсутствующие строки ничего не доказывают.",
                true,
            ),
            Self::InvalidMetadata => (
                "Метаданные не согласованы",
                "Ответ не прошёл обязательную проверку; новые строки этого источника не приняты.",
                true,
            ),
            Self::Cancelled => (
                "Запрос отменён",
                "Результат не принят, в том числе возможные ранее просмотренные строки.",
                true,
            ),
            Self::OwnerChanged => (
                "Область пользователя изменилась",
                "Результат прежней области не принят и её строки не показываются.",
                true,
            ),
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartupCatalogueStatus {
    Observed,
    Unavailable,
    Cancelled,
    OwnerChanged,
    Unsupported,
    InvalidMetadata,
    Limit,
}
impl StartupCatalogueStatus {
    fn message(self) -> (&'static str, &'static str, bool) {
        match self {
            Self::Observed => (
                "Получено ограниченное наблюдение",
                "Принято наблюдение хотя бы одного из двух источников. Отдельно проверьте состояние, завершение и счётчики каждого ключа; строки относятся только к сохранённой в памяти выборке.",
                false,
            ),
            Self::Unavailable => (
                "Наблюдение недоступно",
                "Не получено пригодного результата ни для одного из двух источников. Это не пустой каталог автозагрузки.",
                true,
            ),
            Self::Cancelled => (
                "Чтение отменено",
                "Новый каталог не принят. Отмена не свидетельствует об отсутствии значений.",
                true,
            ),
            Self::OwnerChanged => (
                "Изменилась область текущего пользователя",
                "Прежние метки и строки скрыты; запрос не подтверждает каталог новой области.",
                true,
            ),
            Self::Unsupported => (
                "Способ чтения недоступен",
                "Текущая среда не предоставляет поддерживаемый способ проверки этих источников.",
                true,
            ),
            Self::InvalidMetadata => (
                "Неподтверждённые метаданные",
                "Предоставленный результат не прошёл обязательную проверку.",
                true,
            ),
            Self::Limit => (
                "Достигнут предел чтения",
                "Новый пригодный каталог не подтверждён; проверка не доказывает отсутствие записей.",
                true,
            ),
        }
    }
}

#[derive(Clone)]
pub struct StartupCoverageData {
    pub source: StartupSource,
    pub status: StartupSourceStatus,
    pub enum_calls: u16,
    pub examined: u16,
    pub emitted: u16,
    pub ambiguous: u16,
    pub skipped: u16,
    pub discarded: u16,
    pub withheld: u16,
    pub overflow: u16,
    pub failed_calls: u16,
    pub exhausted: bool,
    pub stable_value_count: Option<u32>,
}
#[derive(Clone)]
pub struct StartupReportData {
    pub status: StartupCatalogueStatus,
    pub started_at: Option<SharedString>,
    pub finished_at: Option<SharedString>,
    pub coverage: [StartupCoverageData; 2],
}
impl StartupCoverageData {
    fn valid(&self) -> bool {
        let classified = u32::from(self.emitted)
            + u32::from(self.ambiguous)
            + u32::from(self.skipped)
            + u32::from(self.discarded)
            + u32::from(self.overflow);
        let calls =
            u32::from(self.examined) + u32::from(self.exhausted) + u32::from(self.failed_calls);
        if self.enum_calls > MAX_CALLS_PER_SOURCE
            || self.examined > MAX_CALLS_PER_SOURCE
            || self.failed_calls > 1
            || self.overflow != u16::from(self.examined == MAX_CALLS_PER_SOURCE)
            || classified != u32::from(self.examined)
            || calls != u32::from(self.enum_calls)
            || u32::from(self.withheld) > u32::from(self.emitted) + u32::from(self.discarded)
            || (self.exhausted && self.failed_calls != 0)
            || self.stable_value_count.is_some_and(|count| {
                count < u32::from(self.examined)
                    || (self.exhausted && count != u32::from(self.examined))
            })
        {
            return false;
        }
        use StartupSourceStatus as S;
        match self.status {
            S::Absent | S::NotRun | S::NotRunLimit => {
                self.enum_calls == 0 && self.stable_value_count.is_none()
            }
            S::Complete => {
                self.exhausted
                    && self.stable_value_count == Some(u32::from(self.examined))
                    && self.discarded == 0
                    && self.overflow == 0
                    && self.skipped == 0
                    && self.ambiguous == 0
                    && self.failed_calls == 0
            }
            S::Partial => {
                self.examined > 0
                    && self.stable_value_count.is_some()
                    && self.discarded == 0
                    && self.overflow == 0
                    && (self.failed_calls != 0 || self.skipped != 0 || self.ambiguous != 0)
            }
            S::Truncated => {
                self.examined > 0
                    && self.stable_value_count.is_some()
                    && self.discarded == 0
                    && !self.exhausted
                    && self.failed_calls == 0
            }
            _ => self.emitted == 0 && self.stable_value_count.is_none(),
        }
    }
}
impl StartupReportData {
    fn valid(&self) -> bool {
        use StartupCatalogueStatus as C;
        use StartupSourceStatus as S;
        let usable = self.coverage.iter().any(|source| source.status.usable());
        self.coverage[0].source == StartupSource::Run
            && self.coverage[1].source == StartupSource::RunOnce
            && self.coverage.iter().all(|source| {
                source.valid() && (source.enum_calls == 0 || self.started_at.is_some())
            })
            && (self.started_at.is_some() || self.finished_at.is_none())
            && ((self.status == C::Observed) == usable)
            && (!usable || (self.started_at.is_some() && self.finished_at.is_some()))
            && self.coverage.iter().all(|source| match source.status {
                S::Cancelled => self.status == C::Cancelled,
                S::OwnerChanged => self.status == C::OwnerChanged,
                S::Limit => self.status == C::Limit,
                _ => true,
            })
            && (self.status != C::Cancelled
                || self.coverage.iter().all(|s| s.status == S::Cancelled))
            && (self.status != C::OwnerChanged
                || self.coverage.iter().all(|s| s.status == S::OwnerChanged))
            && (self.status != C::Unsupported
                || self.coverage.iter().all(|s| s.status == S::NotRun))
    }
}

/// First read and refresh both require explicit, separate current-owner Start.
pub fn startup_consent_panel(palette: Palette) -> Div {
    section("Чтение автозагрузки текущего пользователя", palette)
        .child(notice("Два точных локальных ключа, только метаданные", "После отдельного согласия проверяются только Run и RunOnce в собственной уже загруженной пользовательской области реестра (Shared). Другие профили, машинные ключи, Startup Folder, задания, службы и другие механизмы не проверяются. Не создаются отсутствующие ключи, не выполняется переход через реестровые ссылки.", false, palette))
        .child(fact("Первый источник", r"Software\Microsoft\Windows\CurrentVersion\Run", palette))
        .child(fact("Второй источник", r"Software\Microsoft\Windows\CurrentVersion\RunOnce", palette))
        .child(TextStyle::Body.apply(div().whitespace_normal().child("Запрашиваются только метаданные значений: буквальное имя (включая факт безымянного значения), числовой тип и заявленная длина данных. Сами данные, команды, аргументы, пути и содержимое файлов не читаются. Не проверяются включённость, допустимость команды, факт запуска, приложение-владелец, издатель или подпись. Группы повторяющихся имён отбрасываются, а не сопоставляются по догадке.")))
        .child(notice("Имена могут содержать личный текст", "Даже допустимое точное имя из ограниченного набора ASCII может быть личным текстом. Остальные именованные записи отображаются как «Имя скрыто», без исходного имени, усечения или замены предположением. Безымянный параметр отличим от скрытого именованного. Поиск только по отображаемым именам; сведения только в памяти текущей области, без сохранения в локальной базе, логах или буфере обмена.", true, palette))
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child("До 512 сохраняемых в памяти проб на ключ и одного дополнительного контрольного индекса (до 513 попыток перечисления на ключ, 1026 всего). Фиксированный буфер имени 16 384 единицы UTF-16 (до 16 383 единиц имени), бюджет удерживаемых для сопоставления обычных сырых имён — 4 194 304 единицы UTF-16 на ключ, плюс не более одного отдельного временного контрольного имени до 16 383 единиц UTF-16 только для проверки совпадений; это не данные значений. Общий срок 20 с кооперативно, включая повторную проверку текущей области и ключей; системный вызов может задержать завершение. Участок реестра не наблюдается атомарно или непрерывно.")))
        .child(notice("Никакого автоматического чтения или управления", "Чтение начинается только после отдельного запроса. Обновление заменяет принятую выборку, не доказывая добавление или удаление значений. Запуск, включение, отключение, изменение, удаление и экспорт строк недоступны; чтение не предоставляет разрешения на действие.", false, palette))
}

fn coverage_source(data: &StartupCoverageData, palette: Palette) -> Div {
    let (title, detail, warning) = data.status.message();
    let panel =
        section(data.source.label(), palette).child(notice(title, detail, warning, palette));
    if data.enum_calls == 0 {
        return panel.child(fact("Попыток перечисления значений", "0", palette))
            .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child("Перечисление не выполнялось. Только отдельный статус подтверждённого отсутствия ключа означает соответствующий факт на момент проверки; другие случаи не означают пустой источник.")));
    }
    panel.child(TextStyle::Body.apply(div().whitespace_normal().child(format!("Попыток перечисления: {} · возвращено метаданных: {} · принято строк: {} · пропущено: {}", data.enum_calls, data.examined, data.emitted, data.skipped))))
        .child(TextStyle::Caption.apply(div().whitespace_normal().child(format!("В неоднозначных группах: {} · отброшено: {} · успешная проба за пределом выборки: {} · неудачных вызовов: {}", data.ambiguous, data.discarded, data.overflow, data.failed_calls))))
        .child(fact("Записи со скрытым именем (в числе принятых/отброшенных)", data.withheld.to_string(), palette))
        .child(fact("Фактическая конечная отметка перечисления", if data.exhausted { "Получена" } else { "Не получена" }, palette))
        .child(fact("Согласованное при перепроверке число значений в ключе", data.stable_value_count.map_or_else(|| "Не подтверждено".to_owned(), |count| count.to_string()), palette))
}

/// Fixed two-source actual counters, not a synthetic global complete state.
pub fn startup_coverage_panel(data: &StartupReportData, palette: Palette) -> Div {
    let panel = section("Покрытие Run / RunOnce", palette);
    if !data.valid() {
        return panel.child(notice("Покрытие не подтверждено", "Состояния или счётчики двух источников не согласованы. Нельзя считать отсутствие строк подтверждённым пустым каталогом.", true, palette));
    }
    let (title, detail, warning) = data.status.message();
    panel.child(notice(title, detail, warning, palette))
        .child(TextStyle::Caption.apply(div().whitespace_normal().child(format!("Начало: {} · Окончание: {}", data.started_at.as_ref().map_or("не зафиксировано", |v| v.as_ref()), data.finished_at.as_ref().map_or("не зафиксировано", |v| v.as_ref())))))
        .child(coverage_source(&data.coverage[0], palette))
        .child(coverage_source(&data.coverage[1], palette))
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child("Скрытые имена учитываются отдельно и сами по себе не делают завершённое перечисление неполным. Счётчики относятся лишь к метаданным двух точных ключей при данном запросе. Значения не читались; подтверждённое отсутствие ключа, пустая выборка и недоступный источник — разные результаты.")))
}

fn exact_name(data: &StartupValueName, palette: Palette) -> Div {
    let Some(name) = data.safe_named() else {
        return fact("Имя значения", data.display().0, palette);
    };
    // Safe ASCII label; wrap exact unbroken long names without a copy action.
    let parts = name
        .as_bytes()
        .chunks(12)
        .map(|part| String::from_utf8_lossy(part).into_owned());
    div()
        .min_w_0()
        .flex()
        .flex_col()
        .gap(Spacing::S4.px())
        .child(
            TextStyle::Caption.apply(
                div()
                    .text_color(palette.color(C::TextSecondary))
                    .child("Точное допустимое имя значения"),
            ),
        )
        .child(
            div().min_w_0().flex().flex_wrap().children(
                parts.map(|part| TextStyle::Technical.apply(div().flex_none().child(part))),
            ),
        )
}

/// Selected previously sampled row, no separate native detail query.
pub fn startup_detail_panel(
    data: &StartupRowData,
    finished_at: Option<&SharedString>,
    palette: Palette,
) -> Div {
    let panel = section("Выбранная строка автозагрузки", palette);
    if data.ordinal >= MAX_PER_SOURCE {
        return panel.child(notice(
            "Строка не подтверждена",
            "Индекс выходит за предел принятой выборки; дополнительные сведения не показываются.",
            true,
            palette,
        ));
    }
    panel.child(exact_name(&data.name, palette))
        .child(fact("Источник (собственная область)", data.source.label(), palette))
        .child(fact("Индекс перечисления в этой выборке (с нуля)", data.ordinal.to_string(), palette))
        .child(fact("Заявленный тип данных реестра", type_label(data.value_type), palette))
        .child(fact("Заявленная длина данных значения", format!("{} Б", data.byte_count), palette))
        .child(fact("Окончание наблюдения", finished_at.cloned().unwrap_or_else(|| "Не зафиксировано".into()), palette))
        .child(notice("Данные значения и команда не читались", "Размер — метаданные реестра, не размер программы, результат разбора команды или проверка содержимого. Нулевой размер также не определяет состояние записи. Имя может быть личным текстом; скрытое имя не раскрывается и не ищется по догадке.", false, palette))
        .child(fact("Включённость, запуск, издатель, защита, принадлежность", "Не проверялись", palette))
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child("Нет отдельного нативного чтения при выборе строки. Индекс действует только внутри этого наблюдения и не является системным селектором. Никаких действий над значением, копирования, открытия, запуска или изменения.")))
}

fn notice(title: &'static str, detail: &'static str, warning: bool, palette: Palette) -> Div {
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
                .child(TextStyle::Body.apply(div().whitespace_normal().child(detail))),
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

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unsafe_names_are_withheld_without_becoming_unnamed() {
        assert_eq!(
            StartupValueName::Default.display().0.as_ref(),
            "Без имени (по умолчанию)"
        );
        assert_eq!(
            StartupValueName::NamedWithheld.display().0.as_ref(),
            "Имя скрыто"
        );
        for label in ["Synthetic", "App (Startup)"] {
            assert!(label_safe(label));
        }
        for label in [
            " !Synthetic",
            "*Synthetic",
            "S-1-0",
            "MyToken",
            "https://example.test",
            r"C:\Synthetic.exe",
            "Проверка",
            "App%Name",
            "App@Name",
            "Secret-Key",
        ] {
            assert!(!label_safe(label));
            assert_eq!(
                StartupValueName::Named(label.into()).display().0.as_ref(),
                "Имя скрыто"
            );
        }
    }
}
