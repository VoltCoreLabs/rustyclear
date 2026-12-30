//! Real virtual tables reuse the existing historical table primitive. Single
//! observation choice and inspect-only files / recorded branches; sorting is
//! the owner's actual known-value order, never a placeholder column control.
use super::{
    DISK_ROW_LIMIT, DiskBranchData, DiskFileData, label_or_unknown, optional_size,
    relative_label_safe,
};
use crate::{
    components::snapshots::{
        SNAPSHOT_CHOICE_LIMIT, SnapshotHeaderData,
        table::{CellData, RowState, TableSpec, selectable_row, virtual_table},
    },
    theme::{ColorRole as C, Palette},
};
use gpui::{App, Div, ScrollHandle, Stateful, UniformListScrollHandle, Window};
use std::ops::Range;

static CHOICE_SPEC: TableSpec = TableSpec {
    horizontal_id: "disk-choice-horizontal",
    list_id: "disk-choice-list",
    columns: &[
        (190., "Сохранённое наблюдение"),
        (196., "Начало"),
        (196., "Окончание"),
        (120., "Регистрация"),
        (130., "Режим"),
        (190., "Файловая область"),
        (100., "Строк"),
    ],
    limit: SNAPSHOT_CHOICE_LIMIT,
    empty_title: "В текущей странице нет доступных наблюдений",
    empty_detail: "Если есть продолжение, просмотрите следующую страницу. Отсутствие строк не означает отсутствие исторических данных. Новое чтение не выполняется.",
};
static FILE_SPEC: TableSpec = TableSpec {
    horizontal_id: "disk-files-horizontal",
    list_id: "disk-files-list",
    columns: &[
        (310., "Записанный файл (относительно корня)"),
        (180., "Записанная ветвь"),
        (190., "Логический размер"),
        (190., "Выделенный размер"),
        (145., "Записано ссылок"),
    ],
    limit: DISK_ROW_LIMIT,
    empty_title: "В текущем представлении нет записанных файлов",
    empty_detail: "Это не доказывает отсутствие файлов; неоднозначные и неподтверждённые группы учитываются отдельно. Проверьте покрытие, сводку и фильтр.",
};
static BRANCH_SPEC: TableSpec = TableSpec {
    horizontal_id: "disk-branches-horizontal",
    list_id: "disk-branches-list",
    columns: &[
        (300., "Записанная ветвь"),
        (120., "Файловых строк"),
        (120., "Физических ID"),
        (190., "Известно логически"),
        (190., "Известно выделено"),
        (145., "Неизвестно выделено"),
        (120., "ID с >1 ссылкой"),
    ],
    limit: DISK_ROW_LIMIT,
    empty_title: "В текущем представлении нет распределённых ветвей",
    empty_detail: "Нет соответствующих записанных ветвей в этом представлении. Корневые и нераспределённые файлы учитываются отдельно; это не полный размер каталога.",
};

pub fn disk_choice_table(
    count: usize,
    scroll: UniformListScrollHandle,
    horizontal: ScrollHandle,
    processor: impl Fn(Range<usize>, &mut Window, &mut App) -> Vec<Stateful<Div>> + 'static,
    palette: Palette,
) -> Div {
    virtual_table(&CHOICE_SPEC, count, scroll, horizontal, processor, palette)
}
pub fn disk_choice_row(
    data: &SnapshotHeaderData,
    index: usize,
    focused: bool,
    selected: bool,
    palette: Palette,
    interactive: bool,
    on_inspect: impl Fn(usize, &mut Window, &mut App) + 'static,
) -> Stateful<Div> {
    selectable_row(
        &CHOICE_SPEC,
        data.key.clone(),
        index,
        RowState {
            focused,
            selected,
            interactive,
        },
        vec![
            CellData::text(data.title.clone()),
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
pub fn disk_file_table(
    count: usize,
    scroll: UniformListScrollHandle,
    horizontal: ScrollHandle,
    processor: impl Fn(Range<usize>, &mut Window, &mut App) -> Vec<Stateful<Div>> + 'static,
    palette: Palette,
) -> Div {
    virtual_table(&FILE_SPEC, count, scroll, horizontal, processor, palette)
}
pub fn disk_branch_table(
    count: usize,
    scroll: UniformListScrollHandle,
    horizontal: ScrollHandle,
    processor: impl Fn(Range<usize>, &mut Window, &mut App) -> Vec<Stateful<Div>> + 'static,
    palette: Palette,
) -> Div {
    virtual_table(&BRANCH_SPEC, count, scroll, horizontal, processor, palette)
}
pub fn disk_file_row(
    data: &DiskFileData,
    index: usize,
    focused: bool,
    selected: bool,
    palette: Palette,
    interactive: bool,
    on_inspect: impl Fn(usize, &mut Window, &mut App) + 'static,
) -> Stateful<Div> {
    let branch = if relative_label_safe(data.branch.as_ref()) {
        data.branch.clone()
    } else {
        "Метка ветви не отображается".into()
    };
    selectable_row(
        &FILE_SPEC,
        data.key.clone(),
        index,
        RowState {
            focused,
            selected,
            interactive,
        },
        vec![
            CellData::text(label_or_unknown(data.label.as_ref())),
            CellData::text(branch),
            CellData {
                value: optional_size(data.logical_bytes),
                role: if data.logical_bytes.is_some() {
                    C::Text
                } else {
                    C::Warning
                },
                right: true,
            },
            CellData {
                value: optional_size(data.allocated_bytes),
                role: if data.allocated_bytes.is_some() {
                    C::Text
                } else {
                    C::Warning
                },
                right: true,
            },
            CellData::number(data.link_count as usize),
        ],
        palette,
        on_inspect,
    )
}
pub fn disk_branch_row(
    data: &DiskBranchData,
    index: usize,
    focused: bool,
    selected: bool,
    palette: Palette,
    interactive: bool,
    on_inspect: impl Fn(usize, &mut Window, &mut App) + 'static,
) -> Stateful<Div> {
    let totals = data.totals;
    selectable_row(
        &BRANCH_SPEC,
        data.key.clone(),
        index,
        RowState {
            focused,
            selected,
            interactive,
        },
        vec![
            CellData::text(label_or_unknown(data.label.as_ref())),
            CellData::number(totals.file_rows as usize),
            CellData::number(totals.physical_ids as usize),
            CellData {
                value: totals.logical.known_label(),
                role: if totals.logical.known_ids > 0 {
                    C::Text
                } else {
                    C::Warning
                },
                right: true,
            },
            CellData {
                value: totals.allocated.known_label(),
                role: if totals.allocated.known_ids > 0 {
                    C::Text
                } else {
                    C::Warning
                },
                right: true,
            },
            CellData::number(totals.allocated.unknown_ids as usize),
            CellData::number(totals.multi_link_ids as usize),
        ],
        palette,
        on_inspect,
    )
}
