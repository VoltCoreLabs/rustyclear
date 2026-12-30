//! Explicit metadata-only review of one selected own file for a possible
//! copy-only operation. No content read, vault creation or copy controls here.
mod history;

pub use history::{
    QuarantineCopyAttemptData, QuarantineCopyDisposition, QuarantineCopyIoData,
    QuarantineCopyObservationData, QuarantineCopyPayloadEffect, QuarantineCopyReason,
    QuarantineCopyVaultEffect, quarantine_copy_attempt_panel,
};

use super::{QuarantineQuota, QuarantineRetention, byte_label, fact, notice, section};
use crate::theme::{ColorRole as C, Palette, Spacing, TextStyle};
use gpui::{Div, ParentElement, SharedString, Styled, div};
use unicode_segmentation::UnicodeSegmentation;

const MAX_COPY_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Clone, Copy)]
pub struct QuarantineCopySettingsData {
    pub revision: u32,
    pub retention: QuarantineRetention,
    pub quota: QuarantineQuota,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuarantineCopyReviewStatus {
    QualifiedMetadata,
    Changed,
    UnsafeOrUnavailable,
    AccessDenied,
    Limit,
    Cancelled,
    OwnerChanged,
    Unsupported,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuarantineCopyVaultStatus {
    ExistingQualified,
    Absent,
}
#[derive(Clone)]
pub struct QuarantineCopyReviewData {
    pub source_label: SharedString,
    pub expected_bytes: u64,
    pub settings: QuarantineCopySettingsData,
    pub reserved_bytes: u64,
    pub status: QuarantineCopyReviewStatus,
    pub started_at: Option<SharedString>,
    pub finished_at: Option<SharedString>,
    pub vault: Option<QuarantineCopyVaultStatus>,
    /// Genuine separate release qualification; never inferred from metadata.
    pub launch_qualified: bool,
}

/// Separate current selected-file metadata review. The owner resolves the
/// exact prior graph witness, generation and own scope before actual reading.
pub fn quarantine_copy_review_consent_panel(
    source_label: SharedString,
    expected_bytes: u64,
    palette: Palette,
) -> Div {
    let source = safe_source_label(source_label.as_ref()).then_some(&source_label);
    let panel=section("Предварительная проверка отдельного резервного копирования",palette)
        .child(notice("Только метаданные точного выбранного файла","Выбран обычный ранее наблюдавшийся файл собственной области текущего пользователя с одной жёсткой ссылкой. После отдельного запроса дважды проверяются фиксированные защитные признаки SystemComponent, NoRemove, WindowsInstaller и точный буквальный InstallLocation выбранной собственной регистрации ARP (Shared); строка команды удаления не читается. Проверяются точный ранее наблюдавшийся корень в собственной локальной или перемещаемой области пользователя, физическая идентичность и метаданные выбранного файла, размер, владелец, ACL и условия безопасного доступа. Проверяется существование или подтверждённое отсутствие фиксированной собственной области LocalAppData/RustyClear/quarantine на том же физическом томе. До 30 с кооперативно и не дольше срока действующей привязки; ответ Windows может занять дольше. Содержимое исходника и копий не читается, хранилище и копия не создаются.",false,palette))
        .child(source_fact(source,palette))
        .child(fact("Известный размер выбранного файла по предыдущему наблюдению",byte_label(expected_bytes),palette));
    if source.is_none() || expected_bytes > MAX_COPY_BYTES {
        return panel.child(notice("Не получены допустимые сведения точного файла","Без безопасного отображения точного пути и известного размера в пределах 64 МиБ проверка не подтверждается.",true,palette));
    }
    panel.child(notice("Это не согласие на копирование содержимого","Сейчас согласие относится только к предварительному чтению метаданных выбранного файла. Отдельная будущая операция потребовала бы явного согласия на чтение его содержимого, запись защищённой локальной копии и условия хранения. Исходный объект не удаляется, не перемещается и не изменяется.",false,palette))
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child("Никакого автоматического резервирования, проверки содержимого, восстановления, очистки или запуска другой операции. Принадлежность текущей учётной записи не доказывает исключительную принадлежность файла приложению.")))
}

fn review_notice(status: QuarantineCopyReviewStatus) -> (&'static str, &'static str, bool) {
    match status {
        QuarantineCopyReviewStatus::QualifiedMetadata => (
            "Метаданные выбранной области подтверждены",
            "Получено пригодное наблюдение метаданных точного ранее наблюдавшегося файла и состояния локальной области хранения. Это не прочитанное содержимое, не квитанция о копии и не разрешение выполнения.",
            false,
        ),
        QuarantineCopyReviewStatus::Changed => (
            "Сведения выбранного файла изменились",
            "Предусловия прежнего наблюдения не совпали с актуальной проверкой; результат не подтверждён.",
            true,
        ),
        QuarantineCopyReviewStatus::UnsafeOrUnavailable => (
            "Область не допущена или недоступна",
            "Не подтверждены обязательные условия безопасного чтения или области хранения. Новая копия не создавалась.",
            true,
        ),
        QuarantineCopyReviewStatus::AccessDenied => (
            "Отказано в доступе",
            "Метаданные не подтверждены; повышение прав не выполняется.",
            true,
        ),
        QuarantineCopyReviewStatus::Limit => (
            "Достигнут предел проверки",
            "Пригодные подтверждённые сведения не получены в установленных пределах.",
            true,
        ),
        QuarantineCopyReviewStatus::Cancelled => (
            "Проверка отменена",
            "Новый результат не принят; содержимое файла не копировалось.",
            true,
        ),
        QuarantineCopyReviewStatus::OwnerChanged => (
            "Изменилась область текущего пользователя",
            "Сведения прежней области не приняты и не отображаются.",
            true,
        ),
        QuarantineCopyReviewStatus::Unsupported => (
            "Способ проверки не поддерживается",
            "Текущая среда или выбранная область не предоставляют поддерживаемый способ проверки.",
            true,
        ),
    }
}

/// Present a factual metadata review and the current recorded local policy.
/// Even a qualified metadata status does not authorize or perform a copy.
pub fn quarantine_copy_review_panel(data: &QuarantineCopyReviewData, palette: Palette) -> Div {
    let (title, detail, warning) = review_notice(data.status);
    if data.status == QuarantineCopyReviewStatus::OwnerChanged {
        return section("Результат проверки резервного копирования", palette)
            .child(notice(title, detail, warning, palette))
            .child(notice(
                "Копирование недоступно",
                "Сведения прежней области скрыты; содержимое и хранилище не изменяются.",
                true,
                palette,
            ));
    }
    let source = safe_source_label(data.source_label.as_ref()).then_some(&data.source_label);
    let metadata_valid = source.is_some()
        && data.expected_bytes <= MAX_COPY_BYTES
        && data.settings.revision > 0
        && data.started_at.is_some()
        && data.finished_at.is_some()
        && data.vault.is_some();
    let (title, detail, warning) = if data.status == QuarantineCopyReviewStatus::QualifiedMetadata
        && !metadata_valid
    {
        (
            "Согласованное наблюдение не предоставлено",
            "Проекция проверки неполная или противоречивая; подтверждённые метаданные не устанавливаются.",
            true,
        )
    } else {
        (title, detail, warning)
    };
    let panel = section("Результат проверки резервного копирования", palette)
        .child(source_fact(source, palette))
        .child(fact(
            "Известный размер по выбранной записи",
            byte_label(data.expected_bytes),
            palette,
        ))
        .child(notice(title, detail, warning, palette))
        .child(fact(
            "Начало наблюдения",
            data.started_at
                .clone()
                .unwrap_or_else(|| "Не зафиксировано".into()),
            palette,
        ))
        .child(fact(
            "Окончание наблюдения",
            data.finished_at
                .clone()
                .unwrap_or_else(|| "Не зафиксировано".into()),
            palette,
        ))
        .child(fact(
            "Состояние локальной области хранения при проверке",
            match data.vault.filter(|_| {
                data.status == QuarantineCopyReviewStatus::QualifiedMetadata && metadata_valid
            }) {
                Some(QuarantineCopyVaultStatus::ExistingQualified) => {
                    "Существующая область подтверждена по метаданным"
                }
                Some(QuarantineCopyVaultStatus::Absent) => {
                    "Область не обнаружена в проверке; не создавалась"
                }
                None => "Не подтверждено",
            },
            palette,
        ))
        .child(settings_panel(
            data.settings,
            data.reserved_bytes,
            data.expected_bytes,
            palette,
        ))
        .child(content_disclosure(palette));
    if data.launch_qualified
        && data.status == QuarantineCopyReviewStatus::QualifiedMetadata
        && metadata_valid
    {
        panel.child(notice("Отдельная квалификация отмечена в результате","Эта панель является отчётом метаданных, не согласием на чтение содержимого и не запуском. Требуется отдельное действующее разрешение и явное подтверждение конкретной операции.",false,palette))
    } else {
        panel.child(notice("Копирование содержимого недоступно","Отдельная квалификация выполнения не подтверждена. Проверка не создаёт операцию или намерение копирования; исходник и область хранения не изменяются. Автоматический повтор, очистка и восстановление недоступны.",true,palette))
    }
}

fn content_disclosure(palette: Palette) -> Div {
    section("Отдельное согласие на чтение и сохранение содержимого (не дано)",palette)
        .child(TextStyle::Body.apply(div().whitespace_normal().child("Если отдельное резервное копирование будет квалифицировано и явно подтверждено, читается основной безымянный поток точного обычного файла в режиме только чтения; в защищённой фиксированной собственной области создаётся отдельная новая копия без чтения или перезаписи существующей. До двух полных чтений исходного потока (копирование и заключительная сверка), одна запись нового файла, сброс и полное проверочное чтение этой же копии с проверками конца потока. Предел исходного содержимого 64 МиБ, срок 30 с кооперативно; ответ Windows может занять дольше. Исходный файл не удаляется, не перемещается и не изменяется.")))
        .child(notice("Это копия содержимого, не полная копия всех свойств файла","Дополнительные потоки ADS, исходный ACL, исходные времена и полное множество метаданных не сохраняются как гарантированно восстанавливаемые свойства. Копия не подтверждает исключительное владение приложением, возможность последующего восстановления или освобождение места. При неподтверждённом результате автоматическое исправление, удаление и повтор отсутствуют.",true,palette))
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child("Текущее предварительное согласие не охватывает эту возможную отдельную операцию записи. Условия хранения относятся к созданной записи; наступление срока само по себе не запускает очистку.")))
}
fn settings_panel(
    settings: QuarantineCopySettingsData,
    reserved: u64,
    expected: u64,
    palette: Palette,
) -> Div {
    let panel=section("Условия будущего локального хранения",palette)
        .child(fact("Ревизия настроек",settings.revision.to_string(),palette))
        .child(fact("Срок хранения новой записи",settings.retention.label(),palette))
        .child(fact("Лимит резервирования",settings.quota.label(),palette))
        .child(fact("Зарезервировано в текущем учёте",byte_label(reserved),palette))
        .child(fact("Ожидаемый размер отдельной копии",byte_label(expected),palette))
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child("Лимит и резервирование — локальный учёт, не физический размер существующих копий и не фактическое свободное место. Срок для новой записи не означает автоматическое удаление или вытеснение.")));
    if reserved
        .checked_add(expected)
        .is_none_or(|total| total > settings.quota.bytes())
    {
        panel.child(notice("Будущее резервирование превышает лимит","Существующие записи или копии не будут автоматически освобождены. Копирование не подтверждено.",true,palette))
    } else {
        panel
    }
}

// Exact literal ordinary DOS path display only; actual physical checks are
// separately performed by the owner. Never use this label as a native input.
fn safe_source_label(value: &str) -> bool {
    let bytes = value.as_bytes();
    if !(4..=259).contains(&value.encode_utf16().count())||!bytes[0].is_ascii_alphabetic()||bytes[1]!=b':'||bytes[2]!=b'\\'||value.to_ascii_lowercase().contains("s-1-")||!value.chars().all(|c|!c.is_control()&&!matches!(c,'\u{061c}'|'\u{200e}'|'\u{200f}'|'\u{2028}'..='\u{202e}'|'\u{2066}'..='\u{2069}')){return false;}
    let mut count = 0usize;
    for part in value[3..].split('\\') {
        count += 1;
        if count > 127
            || part.is_empty()
            || matches!(part.chars().last(), Some('.' | ' '))
            || part
                .chars()
                .any(|c| matches!(c, '"' | '%' | '*' | '/' | ':' | '<' | '>' | '?' | '|' | '~'))
        {
            return false;
        }
        let upper = part.to_ascii_uppercase();
        let stem = upper.split('.').next().unwrap_or("").trim_end_matches(' ');
        if matches!(stem, "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$")
            || ["COM", "LPT"].into_iter().any(|prefix| {
                stem.strip_prefix(prefix).is_some_and(|suffix| {
                    matches!(
                        suffix,
                        "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
                    )
                })
            })
        {
            return false;
        }
    }
    count > 0
}
fn source_fact(value: Option<&SharedString>, palette: Palette) -> Div {
    let Some(value) = value else {
        return fact(
            "Точный ранее наблюдавшийся путь",
            "Не отображается безопасно",
            palette,
        );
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
                    .child("Точный ранее наблюдавшийся путь"),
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
