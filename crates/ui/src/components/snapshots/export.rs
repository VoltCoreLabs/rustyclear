//! Explicit redacted report export preview, chosen destination confirmation and
//! factual write acknowledgement. No picker, filesystem action or retry here.
use gpui::{Div, ParentElement, SharedString, Styled, div};

use super::{
    SnapshotDiffCountsData, SnapshotFileComparability, SnapshotSide, fact, notice, recorded_fact,
    section, snapshot_coverage_panel, snapshot_diff_summary_panel,
};
use crate::{
    components::evidence::EvidenceCoverageRow,
    theme::{ColorRole as C, Palette, TextStyle},
};

const MAX_EXPORT_BYTES: u32 = 4 * 1024 * 1024;
const MAX_EXPORT_ROWS: usize = 10_000;

/// The exact explicitly selected and encoded output. No implicit default.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnapshotExportFormat {
    Json,
    Csv,
    Html,
}
impl SnapshotExportFormat {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Json => "JSON",
            Self::Csv => "CSV",
            Self::Html => "HTML",
        }
    }
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Csv => "csv",
            Self::Html => "html",
        }
    }
    fn size_label(self) -> &'static str {
        match self {
            Self::Json => "Фактический размер компактного JSON с переводом строки",
            Self::Csv => "Фактический размер CSV (UTF-8, CRLF)",
            Self::Html => "Фактический размер самостоятельного HTML (UTF-8)",
        }
    }
    fn encoding_note(self) -> &'static str {
        match self {
            Self::Json => {
                "Компактный JSON (UTF-8, завершающий перевод строки); размеры в байтах — точные десятичные строки либо null."
            }
            Self::Csv => {
                "CSV (UTF-8, CRLF): фиксированные столбцы, типизированные строки разделов и сравнения, все поля в кавычках. Точные значения в байтах записаны как текст u64:<десятичное число>, времена — ms:<миллисекунды UTC с начала эпохи Unix>. Неизвестное значение отмечено явно, отсутствующая сторона строки отличается от неизвестного поля. Значения из фиксированного словаря не начинаются с формул; точность и интерпретация сторонней программы чтения CSV не гарантируются."
            }
            Self::Html => {
                "Самостоятельный статический HTML с читаемыми таблицами сводки, покрытия и сравнения. Значения экранированы, стиль встроен, политика содержимого ограничена. Нет скриптов, форм, ссылок или внешних ресурсов. Программа не открывает отчёт автоматически."
            }
        }
    }
}

/// Only renders the scope/selected format. The screen owns actual keyboard
/// choices and a separate Prepare control; None is an intentional no-selection.
pub fn snapshot_export_format_panel(
    selected: Option<SnapshotExportFormat>,
    palette: Palette,
) -> Div {
    let chosen = selected.map_or("Не выбран", SnapshotExportFormat::label);
    let panel = section("Формат полного отчёта", palette)
        .child(fact("Выбранный формат", chosen, palette))
        .child(notice("Один полный обезличенный отчёт", "Во всех трёх форматах сохраняются одни и те же записанные метаданные принятого исторического сравнения A/B, включая сводку и покрытие. Текущий фильтр не ограничивает документ. Выбор формата ничего не записывает; подготовка выполняется отдельно, после чего выбирается и отдельно подтверждается точный путь нового файла.", false, palette));
    let panel = match selected {
        Some(format) => panel.child(TextStyle::Body.apply(div().whitespace_normal().child(format.encoding_note()))),
        None => panel.child(notice("Выберите формат явно", "До выбора формат не установлен и документ не может быть подготовлен.", false, palette))
            .child(fact("JSON", "Компактный структурированный документ.", palette))
            .child(fact("CSV", "Таблица с фиксированными столбцами и точными текстовыми значениями байтов и времени.", palette))
            .child(fact("HTML", "Самостоятельный статический отчёт с таблицами, без скриптов и внешних ресурсов.", palette)),
    };
    panel.child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child("Не более 10 000 строк сравнения и 4 МиБ фактически сериализованного выбранного формата. При превышении предела документ не подготавливается; строки и поля не обрезаются.")))
}

/// Closed presentation of the actual redacted document's historical side.
/// No app/scan ID, original label, filename, registry name or other free text.
#[derive(Clone)]
pub struct SnapshotExportSideData {
    pub observed_at: SharedString,
    pub started_at: SharedString,
    pub finished_at: SharedString,
    pub primary: SharedString,
    pub mode: SharedString,
    pub file_scope: SharedString,
    pub row_count: u32,
    /// Existing closed coverage projection; source labels are typed mappings,
    /// never arbitrary original paths or registry names.
    pub coverage: Vec<EvidenceCoverageRow>,
}
#[derive(Clone)]
pub struct SnapshotExportPreviewData {
    pub format: SnapshotExportFormat,
    pub schema_version: u32,
    pub row_count: usize,
    pub byte_count: u32,
    pub side_a: SnapshotExportSideData,
    pub side_b: SnapshotExportSideData,
    pub counts: SnapshotDiffCountsData,
    pub file_comparability: SnapshotFileComparability,
}
#[derive(Clone)]
pub struct SnapshotExportDestinationData {
    /// Exact chosen output path from the current qualified destination token.
    /// This is not an original/source path in the redacted document.
    pub path: SharedString,
    pub preview: SnapshotExportPreviewData,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnapshotExportWriteStatus {
    Saved,
    CreatedUnverified,
    AlreadyExists,
    CancelledBeforeCreate,
    ExpiredBeforeCreate,
    OwnerChangedBeforeCreate,
    InvalidDocument,
    UnsafeOrUnavailable,
    CreationUnconfirmed,
    OutcomeUnknown,
    Unsupported,
}
#[derive(Clone)]
pub struct SnapshotExportResultData {
    pub format: SnapshotExportFormat,
    pub status: SnapshotExportWriteStatus,
    pub bytes_written: u32,
    pub byte_count: u32,
    /// Owner clears this on scope loss, even if a factual result arrives late.
    pub path: Option<SharedString>,
}

fn preview_valid(data: &SnapshotExportPreviewData) -> bool {
    data.schema_version == 1
        && data.row_count <= MAX_EXPORT_ROWS
        && (1..=MAX_EXPORT_BYTES).contains(&data.byte_count)
}
fn preview_head(data: &SnapshotExportPreviewData, palette: Palette) -> Div {
    section("Подготовленный документ", palette)
        .child(fact("Формат", data.format.label(), palette))
        .child(fact("Версия схемы",data.schema_version.to_string(),palette))
        .child(fact("Строк сравнения (весь принятый отчёт)",data.row_count.to_string(),palette))
        .child(fact(data.format.size_label(),format!("{} Б",data.byte_count),palette))
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child("Предел 10 000 строк сравнения и 4 МиБ фактически сериализованного выбранного формата. Подготовленный документ действует не более 5 минут; он не создаёт файл и не разрешает запись без отдельного подтверждения места назначения.")))
}
fn side_panel(side: SnapshotSide, data: &SnapshotExportSideData, palette: Palette) -> Div {
    let title = match side {
        SnapshotSide::A => "Историческая сторона A в отчёте",
        SnapshotSide::B => "Историческая сторона B в отчёте",
    };
    section(title, palette)
        .child(fact(
            "Прежнее наблюдение",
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
        .child(fact("Тип регистрации", data.primary.clone(), palette))
        .child(fact("Режим наблюдения", data.mode.clone(), palette))
        .child(fact("Файловая область", data.file_scope.clone(), palette))
        .child(fact(
            "Число записанных строк стороны",
            data.row_count.to_string(),
            palette,
        ))
        .child(snapshot_coverage_panel(side, &data.coverage, palette))
}

/// Actual prepared full report, not a reconstruction from the current filter.
/// Product exposes the separate native Choose destination action afterwards.
pub fn snapshot_export_preview_panel(data: &SnapshotExportPreviewData, palette: Palette) -> Div {
    let panel =
        section("Сводка и состав полного отчёта", palette).child(preview_head(data, palette));
    if !preview_valid(data) {
        return panel.child(notice("Документ не подтверждён","Не получены согласованные сведения поддерживаемой схемы, размера и числа строк. Запись недоступна.",true,palette));
    }
    panel.child(notice("Весь принятый отчёт сравнения A/B, не текущий фильтр","В экспорт входят все строки готового сохранённого сравнения, включая только наблюдавшиеся в A/B, несопоставимые и совпадающие метаданные. Фильтры и выбор строки на экране не меняют этот документ. Здесь показаны фактическая сводка и состав полей, а не построчный или побайтовый просмотр выбранного документа. Новое чтение источников или содержимого не выполняется.",false,palette))
        .child(section("Какие поля записываются",palette)
            .child(TextStyle::Body.apply(div().whitespace_normal().child("Версия схемы, фиксированный тип и область отчёта, ограничения его доказательности, исторические времена и область каждой стороны, тип регистрации, режим, записанные счётчики покрытия и исключений, сопоставимость файловых наблюдений и категории сравнения. Документ не доказывает текущее наличие, равенство содержимого, создание, удаление, замену, переименование, принадлежность, освобождаемое место или разрешение действия.")))
            .child(TextStyle::Body.apply(div().whitespace_normal().child("Для каждой существующей стороны строки: записанный порядковый номер внутри снимка (не системный идентификатор), тип и происхождение объекта, известные логический и выделенный размеры в байтах, записанное число ссылок, тип реестра, категория владельца и статус чтения значения. Отсутствующие сведения не заменяются нулём или текстом содержимого.")))
            .child(TextStyle::Body.apply(div().whitespace_normal().child(data.format.encoding_note()))))
        .child(notice("Какие сведения исключены","Имя приложения, исходные имена и метки объектов, исходные файловые пути, имена ключей/значений реестра, ID приложения, снимков, планов и физических объектов, SID, хеши, команды, аргументы, сырые значения, содержимое и произвольный текст не входят в документ. Записанные времена и обезличенные метаданные остаются в отчёте; это не гарантия абсолютной анонимности.",false,palette))
        .child(snapshot_diff_summary_panel(&data.counts,data.file_comparability,palette))
        .child(side_panel(SnapshotSide::A,&data.side_a,palette))
        .child(side_panel(SnapshotSide::B,&data.side_b,palette))
        .child(notice("Следующее действие — только выбор места назначения",format!("Файл не создаётся при подготовке или выборе. Допустимо только новое локальное имя .{} в существующей подтверждённой собственной папке Documents или Downloads без перенаправления. Запись требует отдельного явного подтверждения точного места.",data.format.extension()),false,palette))
}

/// This label is for the *user's output choice* only. The native token and
/// owner perform the actual destination checks; display does not grant writes.
fn safe_output_path(path: &str, format: SnapshotExportFormat) -> bool {
    let bytes = path.as_bytes();
    if !(4..=259).contains(&path.encode_utf16().count()) || !bytes[0].is_ascii_alphabetic() || bytes[1]!=b':' || bytes[2]!=b'\\'
        || path.to_ascii_lowercase().contains("s-1-")
        || !path.chars().all(|c|!c.is_control()&&!matches!(c,'\u{061c}'|'\u{200e}'|'\u{200f}'|'\u{2028}'..='\u{202e}'|'\u{2066}'..='\u{2069}'))
    { return false; }
    let mut parts = path[3..].split('\\');
    let mut count = 0usize;
    let mut leaf = "";
    for part in &mut parts {
        count += 1;
        if count > 127 || !safe_dos_component(part) {
            return false;
        }
        leaf = part;
    }
    leaf.rsplit_once('.').is_some_and(|(stem, extension)| {
        !stem.is_empty() && extension.eq_ignore_ascii_case(format.extension())
    })
}
fn safe_dos_component(part: &str) -> bool {
    if part.is_empty()
        || matches!(part.chars().last(), Some('.' | ' '))
        || part.chars().any(|c| {
            c < ' ' || matches!(c, '"' | '%' | '*' | '/' | ':' | '<' | '>' | '?' | '|' | '~')
        })
    {
        return false;
    }
    let upper = part.to_ascii_uppercase();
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

/// Current exact chosen path is displayed in full and not persisted by UI.
/// Separate Save is owned by the screen; no file creation occurs here.
pub fn snapshot_export_destination_panel(
    data: &SnapshotExportDestinationData,
    palette: Palette,
) -> Div {
    let path = safe_output_path(data.path.as_ref(), data.preview.format).then_some(&data.path);
    let panel = section("Подтверждение места сохранения", palette)
        .child(recorded_fact(
            "Точный выбранный путь нового файла",
            path,
            palette,
        ))
        .child(preview_head(&data.preview, palette));
    if path.is_none() || !preview_valid(&data.preview) {
        return panel.child(notice("Место или документ не подтверждены","Точный безопасно отображаемый путь либо действительные сведения предпросмотра отсутствуют; запись не подтверждается.",true,palette));
    }
    panel.child(notice("Будет создан новый файл только по этому точному пути","Допустима только подтверждённая локальная существующая собственная папка Documents или Downloads без перенаправления. Создание не перезаписывает существующий файл. Новые каталоги не создаются; точный выбранный путь хранится только в памяти текущей области.",false,palette))
        .child(TextStyle::Body.apply(div().whitespace_normal().child(format!("Сохраняется весь подготовленный обезличенный отчёт сравнения A/B в точном формате {}, не текущий фильтр. Нажатие отдельной кнопки сохранения означает явное подтверждение создания этого нового файла, а не публикацию, отправку или открытие отчёта.",data.preview.format.label()))))
        .child(notice("Если запись не подтвердится","Возможно создание неполного или непроверенного файла. Он не будет автоматически удалён, перезаписан или повторно создан. Программа не открывает и не отправляет этот файл автоматически.",true,palette))
}

fn exact_verified(data: &SnapshotExportResultData) -> bool {
    data.status == SnapshotExportWriteStatus::Saved
        && (1..=MAX_EXPORT_BYTES).contains(&data.byte_count)
        && data.bytes_written == data.byte_count
}

fn result_valid(data: &SnapshotExportResultData) -> bool {
    (1..=MAX_EXPORT_BYTES).contains(&data.byte_count)
        && match data.status {
            SnapshotExportWriteStatus::Saved => exact_verified(data),
            SnapshotExportWriteStatus::CreatedUnverified => data.bytes_written <= data.byte_count,
            _ => data.bytes_written == 0,
        }
}

fn result_notice(status: SnapshotExportWriteStatus) -> (&'static str, &'static str, bool) {
    match status {
        SnapshotExportWriteStatus::Saved => (
            "Новый файл сохранён и проверен",
            "Подтверждено создание нового файла, сброс записанных данных и полная побайтовая сверка с подготовленным документом в том же новом файле. Это не гарантия его состояния после закрытия. Файл не открывался для просмотра и не отправлялся автоматически.",
            false,
        ),
        SnapshotExportWriteStatus::CreatedUnverified => (
            "Новый файл создан, запись не подтверждена",
            "Факт создания получен, но полный документ или его проверка не подтверждены. Файл может быть неполным либо непроверенным даже при всех записанных байтах. Созданный файл оставлен без автоматического удаления или исправления.",
            true,
        ),
        SnapshotExportWriteStatus::AlreadyExists => (
            "Имя уже занято",
            "По результату новое создание не выполнено: существующий файл не перезаписывался этим запросом.",
            true,
        ),
        SnapshotExportWriteStatus::CancelledBeforeCreate => (
            "Отменено до создания",
            "Этот запрос не приступил к созданию нового файла. Это не проверка наличия ранее существовавших файлов.",
            true,
        ),
        SnapshotExportWriteStatus::ExpiredBeforeCreate => (
            "Предпросмотр истёк до создания",
            "Не подтверждена актуальность документа; этот запрос не приступил к созданию нового файла.",
            true,
        ),
        SnapshotExportWriteStatus::OwnerChangedBeforeCreate => (
            "Область изменилась до создания",
            "Запись не начата в прежней области. Прежняя метка места назначения скрыта.",
            true,
        ),
        SnapshotExportWriteStatus::InvalidDocument => (
            "Документ не прошёл проверку",
            "Подготовленный документ не принят; этот запрос не приступил к созданию нового файла. Наличие иных файлов не проверено.",
            true,
        ),
        SnapshotExportWriteStatus::UnsafeOrUnavailable => (
            "Место назначения не допущено или недоступно",
            "Подтверждённая область и условия создания нового файла не получены; этот запрос не приступил к созданию. Не делается вывод о наличии или отсутствии других файлов.",
            true,
        ),
        SnapshotExportWriteStatus::CreationUnconfirmed => (
            "Создание не подтверждено",
            "Невозможно подтвердить результат попытки создания. Файл мог появиться; наличие, полнота и соответствие документа не установлены. Автоматический повтор или удаление запрещены.",
            true,
        ),
        SnapshotExportWriteStatus::OutcomeUnknown => (
            "Итог записи неизвестен",
            "Получен неопределённый результат. Файл мог быть создан или частично записан; нельзя утверждать, что его нет. Не производится автоматический повтор, очистка или перезапись.",
            true,
        ),
        SnapshotExportWriteStatus::Unsupported => (
            "Сохранение не поддерживается",
            "Текущая среда не предоставляет поддерживаемый способ записи; создание не предпринималось. Наличие других файлов не установлено.",
            true,
        ),
    }
}

/// Factual acknowledgement can outlive the originating screen; the owner
/// must deliver the actual status and suppress any old owner path.
pub fn snapshot_export_result_panel(data: &SnapshotExportResultData, palette: Palette) -> Div {
    let valid = result_valid(data);
    let (title, detail, warning) = if !valid {
        (
            "Согласованный результат записи не подтверждён",
            "Получены противоречивые сведения записи. Нельзя считать файл полностью проверенным либо отсутствующим; автоматический повтор и удаление не выполняются.",
            true,
        )
    } else {
        result_notice(data.status)
    };
    let path = if data.status == SnapshotExportWriteStatus::OwnerChangedBeforeCreate {
        None
    } else {
        data.path
            .as_ref()
            .filter(|path| safe_output_path(path.as_ref(), data.format))
    };
    let panel = section("Результат сохранения отчёта", palette)
        .child(fact(
            "Формат выполненного запроса",
            data.format.label(),
            palette,
        ))
        .child(notice(title, detail, warning, palette))
        .child(recorded_fact(
            "Место назначения текущей области",
            path,
            palette,
        ))
        .child(fact(
            "Размер подготовленного документа",
            if data.byte_count == 0 {
                "Не подтверждён".to_owned()
            } else {
                format!("{} Б", data.byte_count)
            },
            palette,
        ));
    let panel = if valid
        && matches!(
            data.status,
            SnapshotExportWriteStatus::Saved | SnapshotExportWriteStatus::CreatedUnverified
        ) {
        panel.child(fact(
            "Фактически подтверждённый счётчик записанных байтов",
            format!("{} Б", data.bytes_written),
            palette,
        ))
    } else {
        panel.child(fact(
            "Подтверждённые записанные байты",
            "Нет подтверждённого счётчика записи",
            palette,
        ))
    };
    let panel = if path.is_none() {
        panel.child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child("Метка места назначения отсутствует или скрыта для текущей области. Это не свидетельствует о том, что файл не был создан.")))
    } else {
        panel
    };
    panel.child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child("Никакого автоматического повторения, удаления, перезаписи, открытия или отправки. Проверенный отчёт относится к выбранному историческому сравнению, не к текущему состоянию системы и не к действию удаления.")))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn verified_size_and_creation_uncertainty_are_distinct() {
        let mut result = SnapshotExportResultData {
            format: SnapshotExportFormat::Json,
            status: SnapshotExportWriteStatus::Saved,
            bytes_written: 64,
            byte_count: 64,
            path: None,
        };
        assert!(exact_verified(&result));
        result.bytes_written = 63;
        assert!(!exact_verified(&result));
        assert!(!result_valid(&result));
        result.status = SnapshotExportWriteStatus::CreatedUnverified;
        assert!(result_valid(&result));
        result.status = SnapshotExportWriteStatus::CreationUnconfirmed;
        assert!(!result_valid(&result));
        assert_eq!(
            result_notice(SnapshotExportWriteStatus::CreatedUnverified).0,
            "Новый файл создан, запись не подтверждена"
        );
        assert_eq!(
            result_notice(SnapshotExportWriteStatus::CreationUnconfirmed).0,
            "Создание не подтверждено"
        );
        use SnapshotExportFormat::{Csv, Html, Json};
        assert!(safe_output_path(
            r"C:\Synthetic\Documents\report.json",
            Json
        ));
        assert!(!safe_output_path(r"\\Server\Share\report.json", Json));
        assert!(!safe_output_path(r"C:\S-1-0\report.json", Json));
        assert!(!safe_output_path(r"C:\Synthetic\.json", Json));
        assert!(!safe_output_path(r"C:\Synthetic\COM¹.json", Json));
        assert!(safe_output_path(r"C:\Synthetic\Documents\report.CSV", Csv));
        assert!(safe_output_path(
            r"C:\Synthetic\Documents\report.html",
            Html
        ));
        assert!(!safe_output_path(
            r"C:\Synthetic\Documents\report.json",
            Csv
        ));
        assert!(!safe_output_path(
            r"C:\Synthetic\Documents\report.htm",
            Html
        ));
        assert!(!safe_output_path(r"C:\Synthetic\LPT².csv", Csv));
        assert!(!safe_output_path(r"C:\Synthetic\.html", Html));
    }
}
