//! A/B recorded metadata comparison. Labels do not infer lifecycle changes,
//! identical bytes, physical replacement at a path, or repair authority.

use gpui::{
    App, Div, ElementId, ParentElement, ScrollHandle, SharedString, Stateful, Styled,
    UniformListScrollHandle, Window, div,
};
use std::ops::Range;

use super::{
    SNAPSHOT_DIFF_LIMIT, fact, notice, recorded_fact, section,
    table::{CellData, RowState, TableSpec, selectable_row, virtual_table},
};
use crate::theme::{ColorRole as C, Palette, Spacing, TextStyle};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnapshotDiffReason {
    RootUnavailable,
    RootDifferent,
    OriginDifferent,
    AmbiguousLogicalKey,
    AmbiguousPhysicalIdentity,
    InvalidLiteralPath,
}
impl SnapshotDiffReason {
    const fn label(self) -> &'static str {
        match self {
            Self::RootUnavailable => "Корень не подтверждён в прежних наблюдениях",
            Self::RootDifferent => "Записанные физические корни различаются",
            Self::OriginDifferent => "Различается записанная область происхождения",
            Self::AmbiguousLogicalKey => "Неоднозначный записанный логический ключ",
            Self::AmbiguousPhysicalIdentity => "Неоднозначная записанная физическая идентичность",
            Self::InvalidLiteralPath => "Записанный буквальный путь не сопоставим",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnapshotDiffDisposition {
    SameRecordedMetadata,
    RecordedMetadataDifferent,
    DifferentPhysicalIdentityAtRecordedPath,
    OnlyObservedA,
    OnlyObservedB,
    NotComparable(SnapshotDiffReason),
}
impl SnapshotDiffDisposition {
    pub const fn label(self) -> &'static str {
        match self {
            Self::SameRecordedMetadata => "Совпадают записанные метаданные",
            Self::RecordedMetadataDifferent => "Различаются записанные метаданные",
            Self::DifferentPhysicalIdentityAtRecordedPath => {
                "Различается идентичность по записанному пути"
            }
            Self::OnlyObservedA => "Наблюдалось только в A",
            Self::OnlyObservedB => "Наблюдалось только в B",
            Self::NotComparable(_) => "Несопоставимо",
        }
    }
    const fn detail(self) -> &'static str {
        match self {
            Self::SameRecordedMetadata => {
                "Доступные записанные метаданные совпали. Равенство содержимого файлов или значений реестра не проверялось."
            }
            Self::RecordedMetadataDifferent => {
                "Различаются доступные записанные метаданные; это не доказывает изменение содержимого или механизм изменений."
            }
            Self::DifferentPhysicalIdentityAtRecordedPath => {
                "По одному записанному буквальному пути различаются записанные физические идентичности. Это не доказательство замены, переименования или времени изменения."
            }
            Self::OnlyObservedA | Self::OnlyObservedB => {
                "Сопоставимая запись обнаружена только в одном из двух исторических наборов. Это не доказательство создания, удаления или отсутствия объекта в другой момент."
            }
            Self::NotComparable(reason) => reason.label(),
        }
    }
    const fn role(self) -> C {
        match self {
            Self::SameRecordedMetadata => C::TextSecondary,
            Self::OnlyObservedA | Self::OnlyObservedB => C::Info,
            _ => C::Warning,
        }
    }
}

#[derive(Clone)]
pub struct SnapshotDiffRowData {
    pub key: ElementId,
    pub label: SharedString,
    pub kind: SharedString,
    pub origin: SharedString,
    pub disposition: SnapshotDiffDisposition,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnapshotRecordedKind {
    File,
    Directory,
    RegistryKey,
    RegistryValue,
}
impl SnapshotRecordedKind {
    const fn label(self) -> &'static str {
        match self {
            Self::File => "Файл",
            Self::Directory => "Каталог",
            Self::RegistryKey => "Ключ реестра",
            Self::RegistryValue => "Значение реестра",
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnapshotRecordedOwner {
    KnownCurrentUser,
    Unknown,
    NotApplicable,
}
#[derive(Clone)]
pub enum SnapshotRegistryValueName {
    Default,
    Named(Option<SharedString>),
}
#[derive(Clone)]
pub struct SnapshotRecordedData {
    pub kind: SnapshotRecordedKind,
    pub origin: SharedString,
    /// Safe label from the historical row only. Never native input/selector.
    pub label: Option<SharedString>,
    pub registry_view: Option<SharedString>,
    pub registry_value: Option<SnapshotRegistryValueName>,
    pub logical_bytes: Option<u64>,
    pub allocated_bytes: Option<u64>,
    pub link_count: Option<u32>,
    pub registry_type: Option<u32>,
    pub owner: SnapshotRecordedOwner,
    pub value_read: Option<SharedString>,
}
#[derive(Clone)]
pub struct SnapshotDiffDetailData {
    pub disposition: SnapshotDiffDisposition,
    pub a: Option<SnapshotRecordedData>,
    pub b: Option<SnapshotRecordedData>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnapshotFileComparability {
    SameRecordedRoot,
    NoOrdinaryRows,
    RootUnavailable,
    RootDifferent,
    OriginDifferent,
}
#[derive(Clone, Copy)]
pub struct SnapshotDiffCountsData {
    pub same_recorded_metadata: u32,
    pub different_recorded_metadata: u32,
    pub different_physical_identity: u32,
    pub only_a: u32,
    pub only_b: u32,
    pub not_comparable_a: u32,
    pub not_comparable_b: u32,
    pub excluded_shortcut_a: u32,
    pub excluded_shortcut_b: u32,
    pub excluded_unsupported_a: u32,
    pub excluded_unsupported_b: u32,
}

static DIFF_SPEC: TableSpec = TableSpec {
    horizontal_id: "snapshot-diff-horizontal",
    list_id: "snapshot-diff-list",
    limit: SNAPSHOT_DIFF_LIMIT,
    columns: &[
        (300., "Записанный объект"),
        (140., "Тип"),
        (180., "Происхождение"),
        (370., "Сравнение метаданных"),
    ],
    empty_title: "В текущем представлении нет строк сравнения",
    empty_detail: "Это может быть пустая выборка или результат фильтра. Покрытие и исключённые строки сторон учитываются отдельно; вывод об отсутствии объектов или изменений не делается.",
};
pub fn snapshot_diff_table(
    count: usize,
    scroll: UniformListScrollHandle,
    horizontal: ScrollHandle,
    processor: impl Fn(Range<usize>, &mut Window, &mut App) -> Vec<Stateful<Div>> + 'static,
    palette: Palette,
) -> Div {
    virtual_table(&DIFF_SPEC, count, scroll, horizontal, processor, palette)
}
pub fn snapshot_diff_row(
    data: &SnapshotDiffRowData,
    index: usize,
    focused: bool,
    selected: bool,
    palette: Palette,
    interactive: bool,
    on_inspect: impl Fn(usize, &mut Window, &mut App) + 'static,
) -> Stateful<Div> {
    let disposition = match data.disposition {
        SnapshotDiffDisposition::NotComparable(reason) => {
            format!("Несопоставимо · {}", reason.label()).into()
        }
        other => SharedString::from(other.label()),
    };
    selectable_row(
        &DIFF_SPEC,
        data.key.clone(),
        index,
        RowState {
            focused,
            selected,
            interactive,
        },
        vec![
            CellData::text(data.label.clone()),
            CellData::text(data.kind.clone()),
            CellData::text(data.origin.clone()),
            CellData::role(disposition, data.disposition.role()),
        ],
        palette,
        on_inspect,
    )
}

pub fn snapshot_diff_summary_panel(
    counts: &SnapshotDiffCountsData,
    comparability: SnapshotFileComparability,
    palette: Palette,
) -> Div {
    let (title, detail, warning) = match comparability {
        SnapshotFileComparability::SameRecordedRoot => (
            "Файловая область сопоставима по прежнему корню",
            "Совпала записанная физическая идентичность корня. Это не проверка корня сейчас, не право собственности и не разрешение действия.",
            false,
        ),
        SnapshotFileComparability::NoOrdinaryRows => (
            "Нет обычных файловых строк для сопоставления",
            "В записях нет обычных файловых строк этой категории; это не доказательство отсутствия файлов.",
            false,
        ),
        SnapshotFileComparability::RootUnavailable => (
            "Файловый корень не подтверждён",
            "Прежние метаданные корня не позволяют сравнить соответствующие файловые строки.",
            true,
        ),
        SnapshotFileComparability::RootDifferent => (
            "Различаются записанные корни",
            "Файловые строки не приравниваются при различающихся записанных физических корнях.",
            true,
        ),
        SnapshotFileComparability::OriginDifferent => (
            "Различается происхождение файловой области",
            "Соответствующие файловые строки не сопоставляются при различном записанном происхождении.",
            true,
        ),
    };
    section("Сводка сравнения сохранённых записей",palette).child(notice(title,detail,warning,palette))
        .child(TextStyle::Body.apply(div().whitespace_normal().child(format!("Совпадают метаданные: {} · различаются метаданные: {} · различаются физические идентичности по записанному пути: {}",counts.same_recorded_metadata,counts.different_recorded_metadata,counts.different_physical_identity))))
        .child(TextStyle::BodyEmphasis.apply(div().whitespace_normal().child(format!("Только наблюдалось в A: {} · только наблюдалось в B: {}",counts.only_a,counts.only_b))))
        .child(TextStyle::Body.apply(div().whitespace_normal().child(format!("Несопоставимо: A {} · B {}",counts.not_comparable_a,counts.not_comparable_b))))
        .child(TextStyle::Caption.apply(div().whitespace_normal().child(format!("Исключённые ярлыки: A {} · B {}. Исключённые неподдерживаемые строки: A {} · B {}.",counts.excluded_shortcut_a,counts.excluded_shortcut_b,counts.excluded_unsupported_a,counts.excluded_unsupported_b))))
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child("Сравниваются записанные обычные файловые и реестровые метаданные, не байты содержимого. Сведения о компонентах MSI, контекстах реестра MSI, службах и локальных правилах не сравниваются. Только A/B не означает создание/удаление, различие идентичностей не означает замену. Известные размеры не являются оценкой освобождаемого места.")))
}

pub fn snapshot_diff_detail_panel(
    data: &SnapshotDiffDetailData,
    wide: bool,
    palette: Palette,
) -> Div {
    let a = side("A · прежняя запись", data.a.as_ref(), palette);
    let b = side("B · прежняя запись", data.b.as_ref(), palette);
    let sides = div().min_w_0().flex().gap(Spacing::S8.px());
    let sides = if wide {
        sides
            .items_start()
            .child(div().flex_1().min_w_0().child(a))
            .child(div().flex_1().min_w_0().child(b))
    } else {
        sides.flex_col().child(a).child(b)
    };
    section("Метаданные двух наблюдений",palette)
        .child(notice(data.disposition.label(),data.disposition.detail(),data.disposition.role()==C::Warning,palette))
        .child(sides)
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child("Показаны только сведения из выбранных исторических записей. Текущее состояние, содержимое, исключительная принадлежность и разрешение действия не установлены.")))
}

fn size(value: Option<u64>, applicable: bool) -> SharedString {
    match value {
        Some(bytes) => format!("{bytes} Б").into(),
        None if applicable => "Не определено".into(),
        None => "Не применяется".into(),
    }
}
fn numeric(value: Option<u32>, applicable: bool) -> SharedString {
    match value {
        Some(value) => value.to_string().into(),
        None if applicable => "Не определено".into(),
        None => "Не применяется".into(),
    }
}
fn side(title: &'static str, data: Option<&SnapshotRecordedData>, palette: Palette) -> Div {
    let panel = section(title, palette);
    let Some(data) = data else {
        return panel.child(notice("Соответствующая запись не предоставлена","В этом результате сравнения нет соответствующей записи с данной стороны. Это не доказательство отсутствия объекта.",false,palette));
    };
    let filesystem = matches!(
        data.kind,
        SnapshotRecordedKind::File | SnapshotRecordedKind::Directory
    );
    let file = data.kind == SnapshotRecordedKind::File;
    let registry_value = data.kind == SnapshotRecordedKind::RegistryValue;
    let mut panel = panel
        .child(fact("Тип", data.kind.label(), palette))
        .child(fact("Происхождение записи", data.origin.clone(), palette))
        .child(recorded_fact(
            if filesystem {
                "Записанный путь"
            } else {
                "Записанный ключ"
            },
            data.label.as_ref(),
            palette,
        ));
    if !filesystem {
        panel = panel.child(fact(
            "Вид реестра",
            data.registry_view
                .clone()
                .unwrap_or_else(|| "Не определён".into()),
            palette,
        ));
    }
    if registry_value {
        panel = panel
            .child(match &data.registry_value {
                Some(SnapshotRegistryValueName::Default) => {
                    fact("Имя значения", "По умолчанию", palette)
                }
                Some(SnapshotRegistryValueName::Named(label)) => {
                    recorded_fact("Имя значения", label.as_ref(), palette)
                }
                None => fact("Имя значения", "Не определено", palette),
            })
            .child(fact(
                "Записанный тип значения",
                numeric(data.registry_type, true),
                palette,
            ))
            .child(fact(
                "Записанный статус чтения значения",
                data.value_read
                    .clone()
                    .unwrap_or_else(|| "Не определён".into()),
                palette,
            ));
    }
    panel
        .child(fact(
            "Записанный владелец",
            match data.owner {
                SnapshotRecordedOwner::KnownCurrentUser => "Текущий пользователь наблюдения",
                SnapshotRecordedOwner::Unknown => "Не установлен",
                SnapshotRecordedOwner::NotApplicable => "Не применяется",
            },
            palette,
        ))
        .child(fact(
            if registry_value {
                "Записанный размер значения (метаданные)"
            } else {
                "Записанный логический размер"
            },
            size(data.logical_bytes, file || registry_value),
            palette,
        ))
        .child(fact(
            "Записанный выделенный размер",
            size(data.allocated_bytes, file),
            palette,
        ))
        .child(fact(
            "Записанное число жёстких ссылок",
            numeric(data.link_count, filesystem),
            palette,
        ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn historical_comparison_does_not_infer_lifecycle_or_missing_sizes() {
        assert_eq!(
            SnapshotDiffDisposition::OnlyObservedA.label(),
            "Наблюдалось только в A"
        );
        assert_eq!(
            SnapshotDiffDisposition::OnlyObservedB.label(),
            "Наблюдалось только в B"
        );
        assert_eq!(size(None, true).as_ref(), "Не определено");
        assert_eq!(size(None, false).as_ref(), "Не применяется");
        assert_eq!(size(Some(0), true).as_ref(), "0 Б");
    }
}
