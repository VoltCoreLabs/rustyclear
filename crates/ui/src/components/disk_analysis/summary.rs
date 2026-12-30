//! Disjoint recorded physical-ID accounting and known allocated composition.
//! The bar denominator is checked against the actual total; unknown IDs never
//! enter it and it is not shown for zero, inconsistent or missing denominators.
use super::{
    DISK_ROW_LIMIT, DiskBranchData, DiskFileData, DiskMetricData, DiskObservationData,
    DiskRowCountsData, DiskTotalsData, DiskUnavailableReason, bytes_label, exact_fact, fact,
    label_safe, notice, optional_size, relative_label, relative_label_safe, section,
};
use crate::theme::{ColorRole as C, Palette, Radius, Spacing, TextStyle};
use gpui::{Div, ParentElement, SharedString, Styled, div, relative};

const TOP_BRANCHES: usize = 4;
const BRANCH_COLORS: [C; TOP_BRANCHES] =
    [C::Info, C::AccentHover, C::TextSecondary, C::BorderStrong];
struct Segment {
    label: SharedString,
    bytes: u128,
    role: C,
}

fn row_counts(data: &DiskRowCountsData, palette: Palette) -> Div {
    section("Строки сохранённого наблюдения",palette)
        .child(TextStyle::Body.apply(div().whitespace_normal().child(format!("Обычные файловые строки: {} · каталоги: {}",data.file_rows,data.directory_rows))))
        .child(TextStyle::Caption.apply(div().whitespace_normal().child(format!("Не входят в анализ: реестр {} · ярлыки {} · неподдерживаемые строки {}",data.excluded_registry,data.excluded_shortcut,data.excluded_unsupported))))
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child("Это фактические записанные строки, не число всех объектов диска. Дедупликация физических идентичностей учитывается отдельно.")))
}

pub fn disk_analysis_unavailable_panel(
    reason: DiskUnavailableReason,
    counts: &DiskRowCountsData,
    palette: Palette,
) -> Div {
    let (title, detail) = match reason {
        DiskUnavailableReason::NoOrdinaryRows => (
            "Нет обычных файловых строк для анализа",
            "В выбранной сохранённой записи нет подходящих обычных файловых строк. Это не доказательство отсутствия файлов или пустого диска.",
        ),
        DiskUnavailableReason::RootUnavailable => (
            "Записанный корень не подтверждён",
            "Прежние метаданные корня не позволяют подтвердить область анализа; размеры и распределение не вычисляются.",
        ),
    };
    section("Анализ наблюдения недоступен", palette)
        .child(notice(title, detail, true, palette))
        .child(row_counts(counts, palette))
}

fn metric(label: &'static str, data: DiskMetricData, palette: Palette) -> Div {
    section(label, palette)
        .child(TextStyle::PanelTitle.apply(div().whitespace_normal().child(data.known_label())))
        .child(
            TextStyle::Caption.apply(div().whitespace_normal().child(format!(
                "ID с известным размером: {} · неизвестным: {}",
                data.known_ids, data.unknown_ids
            ))),
        )
}
fn totals_panel(title: &'static str, data: DiskTotalsData, palette: Palette) -> Div {
    section(title, palette)
        .child(
            TextStyle::Body.apply(div().whitespace_normal().child(format!(
                "Файловых строк: {} · физических ID: {} · ID с >1 записанной жёсткой ссылкой: {}",
                data.file_rows, data.physical_ids, data.multi_link_ids
            ))),
        )
        .child(metric("Известная логическая сумма", data.logical, palette))
        .child(metric(
            "Известная выделенная сумма",
            data.allocated,
            palette,
        ))
}
fn compact_bucket(
    label: &'static str,
    detail: &'static str,
    totals: DiskTotalsData,
    palette: Palette,
) -> Div {
    section(label, palette)
        .child(
            TextStyle::Caption.apply(
                div()
                    .whitespace_normal()
                    .text_color(palette.color(C::TextSecondary))
                    .child(detail),
            ),
        )
        .child(
            TextStyle::Body.apply(div().whitespace_normal().child(format!(
                "Строк: {} · физических ID: {} · ID с >1 ссылкой: {}",
                totals.file_rows, totals.physical_ids, totals.multi_link_ids
            ))),
        )
        .child(
            TextStyle::Caption.apply(div().whitespace_normal().child(format!(
                "Логическая сумма: {} · неизвестных ID: {}",
                totals.logical.known_label(),
                totals.logical.unknown_ids
            ))),
        )
        .child(
            TextStyle::Caption.apply(div().whitespace_normal().child(format!(
                "Выделенная сумма: {} · неизвестных ID: {}",
                totals.allocated.known_label(),
                totals.allocated.unknown_ids
            ))),
        )
}

pub fn disk_analysis_summary_panel(
    data: &DiskObservationData,
    counts: &DiskRowCountsData,
    palette: Palette,
) -> Div {
    section("Анализ записанных файловых метаданных",palette)
        .child(notice("Это прежняя ограниченная выборка, не занятость диска","Известные размеры считаются по различным записанным физическим идентичностям, не по всем путям. Повторяющиеся и неподтверждённые сведения не превращаются в дополнительный известный размер. Число жёстких ссылок не доказывает общую принадлежность или возможность удаления.",false,palette))
        .child(exact_fact("Записанный корень",data.root_label.as_ref().filter(|label|label_safe(label.as_ref())),palette))
        .child(fact("Происхождение записанного корня",data.origin.clone(),palette))
        .child(row_counts(counts,palette))
        .child(totals_panel("Итого по записанным физическим ID",data.totals,palette))
        .child(composition_panel(data,palette))
        .child(compact_bucket("Файлы непосредственно в корне","Записанные обычные файлы, распределённые непосредственно в подтверждённый записанный корень.",data.root_files,palette))
        .child(compact_bucket("Неоднозначные физические группы","Повторяющиеся наблюдения одной записанной физической идентичности или неоднозначность совпадения. Только согласованные известные размеры могут учитываться один раз; это не доказательство отдельных файлов или их владельца.",data.ambiguous,palette))
        .child(compact_bucket("Нераспределённые файлы","Допустимые записанные потомки без единственной наблюдавшейся ветви. Это не классификация по назначению файлов.",data.unclassified,palette))
        .child(compact_bucket("Область не подтверждена","Данные группы не допущены к известным суммам. Это не доказательство физического расположения за пределами каталога.",data.outside_qualified_scope,palette))
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child("Ветви и корневые группы относятся только к сохранённым строкам, не к текущему размеру дерева. Размеры не показывают занятость тома, освобождаемое пространство, кеш, документы или другие смысловые категории. Неизвестные размеры не заменяются нулём.")))
}

fn bucket_allocated(data: &DiskObservationData) -> impl Iterator<Item = DiskTotalsData> + '_ {
    [
        data.root_files,
        data.ambiguous,
        data.unclassified,
        data.outside_qualified_scope,
    ]
    .into_iter()
    .chain(data.branches.iter().map(|branch| branch.totals))
}
/// All displayed segments must sum to the known recorded denominator. Do not
/// scale unrelated, missing or overlapping groups to fill an attractive chart.
fn segments(data: &DiskObservationData) -> Option<Vec<Segment>> {
    let denominator = data.totals.allocated.known_bytes;
    if !data.totals.valid()
        || data.branches.len() > DISK_ROW_LIMIT
        || denominator == 0
        || data.totals.allocated.known_ids == 0
        || data.outside_qualified_scope.allocated.known_ids != 0
        || data.outside_qualified_scope.logical.known_ids != 0
    {
        return None;
    }
    let mut known_bytes = 0u128;
    let mut known_ids = 0u32;
    let mut unknown_ids = 0u32;
    let mut ids = 0u32;
    for bucket in bucket_allocated(data) {
        if !bucket.valid() {
            return None;
        }
        known_bytes = known_bytes.checked_add(bucket.allocated.known_bytes)?;
        known_ids = known_ids.checked_add(bucket.allocated.known_ids)?;
        unknown_ids = unknown_ids.checked_add(bucket.allocated.unknown_ids)?;
        ids = ids.checked_add(bucket.physical_ids)?;
    }
    if known_bytes != denominator
        || known_ids != data.totals.allocated.known_ids
        || unknown_ids != data.totals.allocated.unknown_ids
        || ids != data.totals.physical_ids
    {
        return None;
    }
    let mut segments = Vec::new();
    let mut push = |label: SharedString, bytes: u128, role: C| {
        if bytes > 0 {
            segments.push(Segment { label, bytes, role });
        }
    };
    push(
        "Файлы корня".into(),
        data.root_files.allocated.known_bytes,
        C::Accent,
    );
    let mut branches: Vec<_> = data
        .branches
        .iter()
        .filter(|branch| branch.totals.allocated.known_bytes > 0)
        .collect();
    branches.sort_by_key(|branch| std::cmp::Reverse(branch.totals.allocated.known_bytes));
    let mut other = 0u128;
    for (index, branch) in branches.into_iter().enumerate() {
        if index < TOP_BRANCHES {
            let label = relative_label(branch.label.as_ref())
                .cloned()
                .unwrap_or_else(|| format!("Ветвь {} · метка не отображается", index + 1).into());
            push(
                label,
                branch.totals.allocated.known_bytes,
                BRANCH_COLORS[index],
            );
        } else {
            other = other.checked_add(branch.totals.allocated.known_bytes)?;
        }
    }
    push(
        "Неоднозначные группы (известная часть)".into(),
        data.ambiguous.allocated.known_bytes,
        C::Warning,
    );
    push(
        "Нераспределённые (известная часть)".into(),
        data.unclassified.allocated.known_bytes,
        C::TextMuted,
    );
    push(
        "Другие записанные ветви (известная часть)".into(),
        other,
        C::SurfacePressed,
    );
    let sum = segments
        .iter()
        .try_fold(0u128, |sum, segment| sum.checked_add(segment.bytes))?;
    (sum == denominator).then_some(segments)
}

fn composition_panel(data: &DiskObservationData, palette: Palette) -> Div {
    let metric = data.totals.allocated;
    let panel=section("Состав известной выделенной суммы",palette)
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child(format!("Знаменатель — только известная выделенная сумма записанных физических ID: {}. Известных ID: {} · неизвестных вне знаменателя: {}.",metric.known_label(),metric.known_ids,metric.unknown_ids))));
    if metric.known_ids == 0 || metric.known_bytes == 0 {
        return panel.child(notice("Нет положительного известного знаменателя","Доли не строятся без положительной известной суммы. Ноль известных байтов не означает отсутствие файлов или пустой диск; неизвестные размеры не учитываются в долях.",false,palette));
    }
    let Some(segments) = segments(data) else {
        return panel.child(notice(
            "Распределение не подтверждено",
            "Известная сумма и непересекающиеся группы не согласованы; полоса долей не строится.",
            true,
            palette,
        ));
    };
    let denominator = metric.known_bytes;
    panel.child(div().w_full().h(Spacing::S16.px()).flex().overflow_hidden().rounded(Radius::Small.px()).border_1().border_color(palette.color(C::BorderStrong)).children(segments.iter().map(|segment|{
        let fraction=(segment.bytes as f64/denominator as f64) as f32;
        div().w(relative(fraction)).h_full().flex_shrink_0().bg(palette.color(segment.role))
    })))
    .children(segments.into_iter().map(|segment|{
        let percentage=segment.bytes.checked_mul(1000).map(|scaled|scaled/denominator).map_or_else(||"Не вычислена".to_owned(),|value|format!("{},{}%",value/10,value%10));
        div().min_w_0().flex().items_start().gap(Spacing::S8.px())
            .child(div().w(Spacing::S12.px()).h(Spacing::S12.px()).flex_none().rounded(Radius::Small.px()).border_1().border_color(palette.color(C::BorderStrong)).bg(palette.color(segment.role)))
            .child(div().min_w_0().flex_1().flex().flex_col().gap(Spacing::S4.px()).child(exact_fact("Группа",Some(&segment.label),palette)).child(TextStyle::Caption.apply(div().whitespace_normal().child(format!("{} · {}",bytes_label(segment.bytes),percentage)))))
    }))
    .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child("Показаны крупнейшие записанные ветви и остальные известные группы. Цвета — только различение частей, не риск или безопасность. Очень малая доля может не быть видна на полосе; точные известные байты в легенде. Это не распределение занятости диска или оценка освобождаемого объёма.")))
}

pub fn disk_file_detail_panel(data: &DiskFileData, palette: Palette) -> Div {
    section("Записанный файл",palette).child(exact_fact("Относительное записанное расположение",relative_label(data.label.as_ref()),palette))
        .child(exact_fact("Записанная ветвь",relative_label_safe(data.branch.as_ref()).then_some(&data.branch),palette))
        .child(fact("Известный логический размер",optional_size(data.logical_bytes),palette))
        .child(fact("Известный выделенный размер",optional_size(data.allocated_bytes),palette))
        .child(fact("Записанное число жёстких ссылок",data.link_count.to_string(),palette))
        .child(notice("Только исторические метаданные","Записанный размер не подтверждает текущий файл, его содержимое, исключительную принадлежность или возможность освободить место. Число ссылок >1 не позволяет сделать вывод о владельцах. Открытие, копирование и удаление не предоставляются.",false,palette))
}
pub fn disk_branch_detail_panel(data: &DiskBranchData, palette: Palette) -> Div {
    section("Записанная ветвь",palette).child(exact_fact("Относительная метка ветви",relative_label(data.label.as_ref()),palette))
        .child(totals_panel("Суммы только распределённых записанных потомков",data.totals,palette))
        .child(notice("Это не размер всего дерева каталога","Суммы охватывают только распределённые сохранённые файловые метаданные. Другие потомки, текущая папка, содержимое, владельцы и объём освобождаемого места не подтверждены.",false,palette))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn bucket(known: u32, unknown: u32, bytes: u128) -> DiskTotalsData {
        let metric = DiskMetricData {
            known_ids: known,
            unknown_ids: unknown,
            known_bytes: bytes,
        };
        DiskTotalsData {
            file_rows: known + unknown,
            physical_ids: known + unknown,
            multi_link_ids: 0,
            logical: metric,
            allocated: metric,
        }
    }
    #[test]
    fn known_allocated_composition_excludes_unknown_and_rejects_bad_denominator() {
        let empty = bucket(0, 0, 0);
        let mut data = DiskObservationData {
            root_label: None,
            origin: "Synthetic".into(),
            totals: bucket(1, 1, 16),
            root_files: bucket(1, 0, 16),
            branches: Vec::new(),
            ambiguous: empty,
            unclassified: empty,
            outside_qualified_scope: bucket(0, 1, 0),
        };
        let built = segments(&data).expect("actual known denominator");
        assert_eq!(built.len(), 1);
        assert_eq!(built[0].bytes, 16);
        data.totals.allocated.known_bytes = 17;
        assert!(segments(&data).is_none());
        assert_eq!(
            bucket(0, 1, 0).allocated.known_label().as_ref(),
            "Не определено"
        );
        assert_eq!(bucket(1, 0, 0).allocated.known_label().as_ref(), "0 Б");
    }
}
