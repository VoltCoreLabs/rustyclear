//! One bounded historical page and explicit independent A/B roles.

use gpui::{
    App, Div, ElementId, ParentElement, ScrollHandle, SharedString, Stateful, Styled,
    UniformListScrollHandle, Window, div,
};
use std::ops::Range;

use crate::{
    components::evidence::{EvidenceCoverageRow, evidence_coverage},
    theme::{ColorRole as C, Palette, TextStyle},
};

use super::{
    SNAPSHOT_CHOICE_LIMIT, fact, notice, section,
    table::{CellData, RowState, TableSpec, selectable_row, virtual_table},
};

#[derive(Clone)]
pub struct SnapshotHeaderData {
    /// A stable local snapshot ID, never a path or owner identity.
    pub key: ElementId,
    pub title: SharedString,
    pub observed_at: SharedString,
    pub started_at: SharedString,
    pub finished_at: SharedString,
    pub primary: SharedString,
    pub mode: Option<SharedString>,
    pub file_scope: Option<SharedString>,
    pub plan_revision: SharedString,
    pub row_count: usize,
}

#[derive(Clone, Copy)]
pub struct SnapshotChoiceRowState {
    pub focused: bool,
    pub selected: bool,
    pub side_a: bool,
    pub side_b: bool,
    pub interactive: bool,
}

#[derive(Clone, Copy)]
pub enum SnapshotSide {
    A,
    B,
}
impl SnapshotSide {
    const fn title(self) -> &'static str {
        match self {
            Self::A => "Снимок A",
            Self::B => "Снимок B",
        }
    }
    const fn coverage_title(self) -> &'static str {
        match self {
            Self::A => "Покрытие снимка A",
            Self::B => "Покрытие снимка B",
        }
    }
}

static CHOICE_SPEC: TableSpec = TableSpec {
    horizontal_id: "snapshot-choice-horizontal",
    list_id: "snapshot-choice-list",
    limit: SNAPSHOT_CHOICE_LIMIT,
    columns: &[
        (190., "Снимок"),
        (68., "Роль"),
        (196., "Начало"),
        (196., "Окончание"),
        (120., "Регистрация"),
        (130., "Режим"),
        (190., "Файловая область"),
        (100., "Записей"),
    ],
    empty_title: "В текущей странице нет доступных снимков",
    empty_detail: "Это не подтверждает отсутствие исторических записей. Если есть продолжение, просмотрите следующую страницу. Снимки не создаются автоматически.",
};

pub fn snapshot_choice_table(
    count: usize,
    scroll: UniformListScrollHandle,
    horizontal: ScrollHandle,
    processor: impl Fn(Range<usize>, &mut Window, &mut App) -> Vec<Stateful<Div>> + 'static,
    palette: Palette,
) -> Div {
    virtual_table(&CHOICE_SPEC, count, scroll, horizontal, processor, palette)
}

pub fn snapshot_choice_row(
    data: &SnapshotHeaderData,
    index: usize,
    state: SnapshotChoiceRowState,
    palette: Palette,
    on_inspect: impl Fn(usize, &mut Window, &mut App) + 'static,
) -> Stateful<Div> {
    let role = match (state.side_a, state.side_b) {
        (true, false) => "A",
        (false, true) => "B",
        (false, false) => "—",
        (true, true) => "A / B",
    };
    selectable_row(
        &CHOICE_SPEC,
        data.key.clone(),
        index,
        RowState {
            focused: state.focused,
            selected: state.selected,
            interactive: state.interactive,
        },
        vec![
            CellData::text(data.title.clone()),
            CellData::role(
                role,
                if state.side_a || state.side_b {
                    C::AccentText
                } else {
                    C::TextSecondary
                },
            ),
            CellData::text(data.started_at.clone()),
            CellData::text(data.finished_at.clone()),
            CellData::text(data.primary.clone()),
            CellData::role(
                data.mode.clone().unwrap_or_else(|| "Не сохранён".into()),
                if data.mode.is_some() {
                    C::Text
                } else {
                    C::Warning
                },
            ),
            CellData::role(
                data.file_scope
                    .clone()
                    .unwrap_or_else(|| "Не сохранена".into()),
                if data.file_scope.is_some() {
                    C::Text
                } else {
                    C::Warning
                },
            ),
            CellData::number(data.row_count),
        ],
        palette,
        on_inspect,
    )
}

pub fn snapshot_side_panel(
    side: SnapshotSide,
    data: Option<&SnapshotHeaderData>,
    palette: Palette,
) -> Div {
    let panel = section(side.title(), palette);
    let Some(data) = data else {
        return panel.child(notice("Снимок не выбран","Выберите доступную историческую запись и явно назначьте ей эту роль. Автоматический выбор не выполняется.",false,palette));
    };
    let panel = panel
        .child(fact("Запись", data.title.clone(), palette))
        .child(fact("Источник регистрации", data.primary.clone(), palette))
        .child(fact(
            "Прежнее наблюдение приложения",
            data.observed_at.clone(),
            palette,
        ))
        .child(fact("Начало чтения", data.started_at.clone(), palette))
        .child(fact("Окончание чтения", data.finished_at.clone(), palette))
        .child(fact("Ревизия плана", data.plan_revision.clone(), palette))
        .child(fact(
            "Записано объектов",
            data.row_count.to_string(),
            palette,
        ))
        .child(fact(
            "Режим прежнего сканирования",
            data.mode.clone().unwrap_or_else(|| "Не сохранён".into()),
            palette,
        ))
        .child(fact(
            "Файловая область прежнего сканирования",
            data.file_scope
                .clone()
                .unwrap_or_else(|| "Не сохранена".into()),
            palette,
        ));
    if data.mode.is_none() || data.file_scope.is_none() {
        panel.child(notice("Исторический формат","Один или несколько обязательных параметров сравнения не сохранены. Этот снимок может отображаться для сведения, но сравнение не подтверждено.",true,palette))
    } else {
        panel.child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child("Сохранённые метаданные наблюдения, не текущая проверка и не резервная копия.")))
    }
}

/// The owner supplies actual A/B selected summaries separately, before the
/// user's explicit compare action. No capture, query or write is initiated here.
pub fn snapshot_compare_consent_panel(palette: Palette) -> Div {
    section("Локальное сравнение A и B",palette).child(notice(
        "Только сохранённые наблюдения выбранного приложения",
        "Два разных явно выбранных снимка сравниваются только для точной регистрации того же приложения текущего пользователя, с совпадающими режимом и файловой областью. Для машинной области исторический наблюдатель не зафиксирован; этот режим недоступен. Старые несовместимые записи не реконструируются.",false,palette))
        .child(TextStyle::Body.apply(div().whitespace_normal().child("Сравнение читает локальные сохранённые метаданные: до 5000 строк с каждой стороны и 10000 строк результата. Windows используется только для проверки принадлежности к текущему обычному пользователю до и после сравнения и порядкового сравнения уже сохранённых строк. Новые чтения источников регистрации, обход папок, чтение реестра, файлов или их содержимого не выполняются. Снимки — не образ системы, не резервная копия и не мониторинг установки.")))
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child("Наблюдение только в A/B не доказывает создание, удаление, переименование или порядок изменений. Различие физической идентичности по записанному пути не доказывает замену. Покрытие сторон учитывается отдельно. Само сравнение не создаёт файл отчёта, не очищает и не восстанавливает объекты; экспорт требует отдельного подтверждения.")))
}

pub fn snapshot_coverage_panel(
    side: SnapshotSide,
    rows: &[EvidenceCoverageRow],
    palette: Palette,
) -> Div {
    let panel=section(side.coverage_title(),palette).child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child("Историческое покрытие только этой стороны. Счётчики разных типов источников и областей не суммируются; даже завершённый обход не доказывает отсутствие ненаблюдавшихся объектов.")));
    if rows.is_empty() {
        panel.child(notice(
            "Покрытие не сохранено",
            "Сведения о покрытии отсутствуют в этой записи; они не заменяются фиктивными нулями.",
            true,
            palette,
        ))
    } else {
        panel.child(evidence_coverage(rows, palette))
    }
}
