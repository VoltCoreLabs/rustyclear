//! Action-specific image review and recorded provider attempt presentation.
//! No launch, command construction, raw digest, signer certificate or retry.

use gpui::{Div, ParentElement, SharedString, Styled, div};
use unicode_segmentation::UnicodeSegmentation;

use super::{PlanReviewTone as Tone, fact, notice, section};
use crate::theme::{ColorRole as C, Palette, Spacing, TextStyle};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum StandardPreparationStatus {
    VerifiedImage,
    Ineligible,
    Changed,
    OwnerChanged,
    Unavailable,
    Unsupported,
    Cancelled,
    Limit,
    SignatureUnavailable,
    UnsafeToken,
    InvalidMetadata,
}

/// The exact safe prior endpoint and actual leaf signer, obtained only by
/// an accepted current image observation; never persisted by this component.
#[derive(Clone)]
pub struct StandardImageData {
    pub endpoint: SharedString,
    pub signer: SharedString,
    pub started_at: SharedString,
    pub finished_at: SharedString,
}

#[derive(Clone)]
pub struct StandardUninstallReviewData {
    pub status: StandardPreparationStatus,
    pub image: Option<StandardImageData>,
    /// A genuine provider capability, not inferred from a valid signature.
    pub launch_qualified: bool,
}

/// The owner separately verifies the selected current own ARP binding and
/// exact F07A graph witness with no arguments, and requests actual proof.
pub fn standard_uninstall_consent_panel(
    application: SharedString,
    endpoint: SharedString,
    palette: Palette,
) -> Div {
    section("Отдельная проверка образа штатного удаления",palette)
        .child(notice(
            "Проверяем только ранее наблюдавшийся точный файл, не запускаем его",
            "Область — собственная регистрация текущего обычного пользователя (ARP, Shared), согласованный предыдущий граф и точная стандартная ссылка без аргументов. Другие кандидаты, чужие профили, новое расположение из строки удаления, тихий режим и повышение прав не допускаются.",
            Tone::Info,palette))
        .child(value_fact("Выбранное приложение",application,palette))
        .child(if safe_display_label(endpoint.as_ref(),4096){exact_fact("Точный ранее наблюдавшийся путь EXE",&endpoint,palette)}else{notice("Точный путь не отображается безопасно","Пригодный точный путь не предоставлен; подтверждение выбранного образа недоступно.",Tone::Warning,palette)})
        .child(TextStyle::Body.apply(div().whitespace_normal().child(
            "Повторно проверяются фиксированные признаки SystemComponent, NoRemove, WindowsInstaller, стандартная строка и необходимое буквальное InstallLocation выбранной регистрации (до двух выборок, до 10 попыток чтения содержимого; служебные запросы метаданных отдельно); QuietUninstallString — только тип и размер, без содержимого. Проверяется тот же известный корень и файл, новый путь не открывается. В этой проверке образа — до двух полных чтений SHA-256 по 64 МиБ каждое (до 128 МиБ прямых чтений), дополнительно ограниченные чтения PE-заголовка и проверки конца файла. Встроенная подпись Authenticode и отзыв сертификата проверяются по локальному кешу; объём внутренних чтений WinTrust не измерен. Сетевой поиск, каталоговые подписи и ARP Publisher не используются как подтверждение подписанта. Сырой хеш, сертификат, содержимое команды и аргументы не отображаются и не сохраняются.",
        )))
        .child(notice(
            "Это не разрешение запуска",
            "Даже принятая подпись не доказывает исключительное владение, безопасность действий или сохранность пользовательских данных. Сторонний деинсталлятор в принципе может изменить данные или запросить перезагрузку; полного отката и полного удаления этим наблюдением не гарантируется. Сейчас запуск и очистка не выполняются, операция и намерение удаления не создаются.",
            Tone::Warning,palette))
}

pub fn standard_uninstall_report_panel(
    data: &StandardUninstallReviewData,
    palette: Palette,
) -> Div {
    let panel = section("Результат проверки образа", palette);
    let image_valid = data.image.as_ref().is_some_and(|image| {
        safe_display_label(image.endpoint.as_ref(), 4096)
            && safe_display_label(image.signer.as_ref(), 1024)
    });
    let panel=match (data.status,&data.image) {
        (StandardPreparationStatus::VerifiedImage,Some(image)) if image_valid=>panel
            .child(notice(
                "Получено наблюдение проверенного образа",
                "Получены безопасно отображаемые сведения текущей проверки точного ранее наблюдавшегося файла и фактического подписанта, только в памяти текущей проверки. Подпись не означает разрешение запуска, гарантию принадлежности или доверие к любым действиям издателя.",
                Tone::Info,palette))
            .child(exact_fact("Точный путь наблюдавшегося EXE",&image.endpoint,palette))
            .child(exact_fact("Подписант по принятой проверке Authenticode",&image.signer,palette))
            .child(fact("Начало проверки",&image.started_at,palette))
            .child(fact("Окончание проверки",&image.finished_at,palette)),
        (StandardPreparationStatus::VerifiedImage,None)|(_,Some(_))=>panel.child(notice(
            "Согласованные сведения образа не предоставлены",
            "Проекция результата неполная, противоречивая или не может быть безопасно отображена; подтверждённый образ не показывается.",Tone::Warning,palette)),
        (status,None)=>{
            let (title,detail)=preparation_failure(status);
            panel.child(notice(title,detail,Tone::Warning,palette))
        }
    };
    if data.launch_qualified
        && data.status == StandardPreparationStatus::VerifiedImage
        && image_valid
    {
        panel.child(notice(
            "Отдельная квалификация отмечена в результате",
            "Это панель наблюдения, а не разрешение исполнения. Запуск из этой панели отсутствует; необходимы действующие предусловия и отдельное явное подтверждение конкретной операции.",Tone::Info,palette))
    } else {
        panel.child(notice(
            "Запуск штатного поставщика недоступен",
            "Отдельная квалификация штатного выполнения не подтверждена. Проверка образа не создаёт операцию или намерение удаления. Автоматический запуск, очистка и повтор попытки не выполняются.",Tone::Warning,palette))
    }
}

fn preparation_failure(status: StandardPreparationStatus) -> (&'static str, &'static str) {
    match status {
        StandardPreparationStatus::VerifiedImage => (
            "Сведения образа не предоставлены",
            "Подтверждённое наблюдение отсутствует.",
        ),
        StandardPreparationStatus::Ineligible => (
            "Выбранная регистрация не подходит",
            "Не выполнены условия узкой проверки собственного прямого поставщика без аргументов.",
        ),
        StandardPreparationStatus::Changed => (
            "Сведения изменились",
            "Предусловия прежнего наблюдения не совпали с актуальной проверкой; результат не принят.",
        ),
        StandardPreparationStatus::OwnerChanged => (
            "Изменилась область текущего пользователя",
            "Результат прежней области не принят и не отображается.",
        ),
        StandardPreparationStatus::Unavailable => (
            "Проверка недоступна",
            "Пригодные сведения выбранного образа не получены.",
        ),
        StandardPreparationStatus::Unsupported => (
            "Способ проверки не поддерживается",
            "Текущая среда не предоставляет нужного способа проверки.",
        ),
        StandardPreparationStatus::Cancelled => (
            "Проверка отменена",
            "Сведения образа не приняты. Запуск не выполнялся, намерение удаления не создано.",
        ),
        StandardPreparationStatus::Limit => (
            "Достигнут предел проверки",
            "Проверка не дала пригодного результата в заданных пределах.",
        ),
        StandardPreparationStatus::SignatureUnavailable => (
            "Подпись или подписант не подтверждены",
            "Не получено пригодного результата ограниченной локальной проверки встроенной подписи. Без дополнительного подтверждения запуск недоступен.",
        ),
        StandardPreparationStatus::UnsafeToken => (
            "Контекст выполнения не допущен",
            "Не подтверждён допустимый обычный пользовательский контекст; повышение прав не выполняется.",
        ),
        StandardPreparationStatus::InvalidMetadata => (
            "Некорректные сведения проверки",
            "Результат не прошёл обязательные условия и не принят.",
        ),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum StandardPrelaunchBlocker {
    Cancelled,
    Changed,
    Unqualified,
    UnsafeToken,
    Unavailable,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum StandardUncertainReason {
    ResumeUncertain,
    SuspendedStopUncertain,
    WaitFailed,
    WaitLimit,
    WaitCancelled,
    ExitUnavailable,
}
#[derive(Clone)]
pub enum StandardProcessOutcome {
    NotAttempted(StandardPrelaunchBlocker),
    CreateFailed(SharedString),
    StoppedBeforeResume(StandardPrelaunchBlocker),
    Exited {
        code: u32,
    },
    Uncertain {
        reason: StandardUncertainReason,
        error: Option<SharedString>,
    },
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum StandardRegistrationObservation {
    NotChecked,
    Present,
    Absent,
    Unavailable,
}
#[derive(Clone)]
pub struct StandardExecutionData {
    pub process: StandardProcessOutcome,
    pub registration: StandardRegistrationObservation,
    pub started_at: Option<SharedString>,
    pub finished_at: Option<SharedString>,
}
#[derive(Clone)]
pub struct StandardAttemptData {
    pub review_plan_id: SharedString,
    pub review_revision: SharedString,
    pub graph_id: SharedString,
    pub matched_object: SharedString,
    pub step: u32,
    pub attempt: u32,
    pub proof_at: SharedString,
    pub confirmed_at: SharedString,
    pub observation: Option<StandardExecutionData>,
    pub reconciliation_required: bool,
}

/// Only an actual durable attempt attached to the selected history record.
/// A missing observation after intent is intentionally unresolved, not no-op.
pub fn standard_uninstall_attempt_panel(data: &StandardAttemptData, palette: Palette) -> Div {
    let panel=section("Записанная попытка штатного поставщика",palette)
        .child(notice(
            "Историческая запись одной попытки",
            "Показаны только сохранённые сведения намерения и наблюдения процесса. Они не подтверждают текущее состояние, не дают разрешение повторного запуска или восстановления и не описывают полное удаление приложения.",Tone::Info,palette))
        .child(fact("ID исходного предварительного плана",&data.review_plan_id,palette))
        .child(fact("Ревизия предварительного плана",&data.review_revision,palette))
        .child(fact("ID прежнего графа",&data.graph_id,palette))
        .child(fact("ID прежнего наблюдавшегося объекта",&data.matched_object,palette))
        .child(value_fact("Индекс шага",data.step.to_string(),palette))
        .child(value_fact("Попытка",data.attempt.to_string(),palette))
        .child(fact("Время проверки образа по записи",&data.proof_at,palette))
        .child(fact("Время отдельного подтверждения по записи",&data.confirmed_at,palette));
    let panel = if let Some(observation) = &data.observation {
        panel.child(execution_panel(observation, palette))
    } else {
        panel.child(notice(
            "Намерение записано, результат не записан",
            "Неизвестно, предпринимался ли запуск и какие могли быть последствия. Это не отмена до намерения и не подтверждение отсутствия изменений. Автоматическое повторение или прекращение внешнего процесса не производится.",Tone::Warning,palette))
    };
    if data.reconciliation_required {
        panel.child(notice("Нужна сверка", "Журнал отмечает необходимость сверки. Результат попытки не разрешает повторное выполнение; история не запускает ремонт, удаление или очистку.",Tone::Warning,palette))
    } else if observation_requires_reconciliation(data.observation.as_ref()) {
        panel.child(notice("Нужна сверка", "Отметка журнала о сверке отсутствует, однако записанное наблюдение не подтверждает согласованный итог этой попытки. Неизвестные сведения не достраиваются, автоматический повтор и действия недоступны.",Tone::Warning,palette))
    } else {
        panel.child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child("В записи не отмечена необходимость отдельной сверки. Это не означает полного удаления, отсутствия оставшихся данных или возможность нового действия.")))
    }
}

/// A defensive presentation consistency check, never a new journal outcome.
/// Missing evidence or contradictory process/registration facts cannot create
/// a positive history assertion even if the stored reconciliation flag is false.
fn observation_requires_reconciliation(data: Option<&StandardExecutionData>) -> bool {
    let Some(data) = data else {
        return true;
    };
    !matches!(
        (&data.process, data.registration),
        (
            StandardProcessOutcome::NotAttempted(_) | StandardProcessOutcome::CreateFailed(_),
            StandardRegistrationObservation::NotChecked
        ) | (
            StandardProcessOutcome::Exited { code: 0 },
            StandardRegistrationObservation::Absent
        )
    )
}

fn execution_panel(data: &StandardExecutionData, palette: Palette) -> Div {
    let (label, detail, tone) = process_summary(&data.process);
    let panel = section("Фактические наблюдения процесса", palette)
        .child(notice(label, detail, tone, palette))
        .child(value_fact(
            "Начало наблюдения",
            data.started_at
                .clone()
                .unwrap_or_else(|| "Не записано".into()),
            palette,
        ))
        .child(value_fact(
            "Окончание наблюдения",
            data.finished_at
                .clone()
                .unwrap_or_else(|| "Не записано".into()),
            palette,
        ));
    let panel = match &data.process {
        StandardProcessOutcome::NotAttempted(blocker)
        | StandardProcessOutcome::StoppedBeforeResume(blocker) => panel.child(value_fact(
            "Записанная причина",
            blocker_label(*blocker),
            palette,
        )),
        StandardProcessOutcome::CreateFailed(code) => {
            panel.child(fact("Записанный код ошибки создания", code, palette))
        }
        StandardProcessOutcome::Exited { code } => panel.child(value_fact(
            "Фактический код завершения процесса",
            format!("{code} (0x{code:08X})"),
            palette,
        )),
        StandardProcessOutcome::Uncertain { reason, error } => {
            let panel = panel.child(value_fact(
                "Причина неопределённости",
                uncertain_label(*reason),
                palette,
            ));
            if let Some(code) = error {
                panel.child(fact("Записанный код ошибки", code, palette))
            } else {
                panel
            }
        }
    };
    let (label, detail) = registration_summary(data.registration);
    panel.child(notice(label,detail,if data.registration==StandardRegistrationObservation::Absent{Tone::Info}else{Tone::Warning},palette))
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child("Код процесса и наблюдение выбранной регистрации — отдельные факты. Даже код 0 и отсутствие точной регистрации не доказывают полного удаления приложения, файлов, зависимостей или пользовательских данных. Состояние сторонних дочерних процессов не установлено.")))
}

fn process_summary(process: &StandardProcessOutcome) -> (&'static str, &'static str, Tone) {
    match process {
        StandardProcessOutcome::NotAttempted(_) => (
            "Запуск не предпринят",
            "Намерение записано, но по записанному результату попытка создания процесса не предпринималась.",
            Tone::Warning,
        ),
        StandardProcessOutcome::CreateFailed(_) => (
            "Создание процесса не удалось",
            "Записана ошибка создания процесса. Код относится к этой попытке, не к состоянию приложения.",
            Tone::Warning,
        ),
        StandardProcessOutcome::StoppedBeforeResume(_) => (
            "Созданный приостановленный процесс остановлен до первого продолжения",
            "Результат описывает попытку остановки до первого возобновления. Это не доказательство отсутствия внешних изменений.",
            Tone::Warning,
        ),
        StandardProcessOutcome::Exited { .. } => (
            "Получен код завершения процесса",
            "Зафиксирован фактический код завершения штатного поставщика. Это не подтверждённый итог удаления приложения.",
            Tone::Info,
        ),
        StandardProcessOutcome::Uncertain { .. } => (
            "Результат процесса неопределён",
            "Нельзя подтвердить завершение или отсутствие изменений. Ожидание могло прекратиться без прекращения процесса; автоматического повторения или завершения внешнего процесса нет.",
            Tone::Warning,
        ),
    }
}
fn blocker_label(reason: StandardPrelaunchBlocker) -> &'static str {
    match reason {
        StandardPrelaunchBlocker::Cancelled => "Отменено до начала выполнения",
        StandardPrelaunchBlocker::Changed => "Предусловия изменились",
        StandardPrelaunchBlocker::Unqualified => "Выполнение не квалифицировано",
        StandardPrelaunchBlocker::UnsafeToken => "Контекст пользователя не допущен",
        StandardPrelaunchBlocker::Unavailable => "Необходимые сведения недоступны",
    }
}
fn uncertain_label(reason: StandardUncertainReason) -> &'static str {
    match reason {
        StandardUncertainReason::ResumeUncertain => "Возобновление процесса не подтверждено",
        StandardUncertainReason::SuspendedStopUncertain => {
            "Остановка приостановленного процесса не подтверждена"
        }
        StandardUncertainReason::WaitFailed => "Ошибка ожидания процесса",
        StandardUncertainReason::WaitLimit => "Достигнут предел ожидания",
        StandardUncertainReason::WaitCancelled => {
            "Ожидание отменено (не подтверждение остановки процесса)"
        }
        StandardUncertainReason::ExitUnavailable => "Код завершения недоступен",
    }
}
fn registration_summary(state: StandardRegistrationObservation) -> (&'static str, &'static str) {
    match state {
        StandardRegistrationObservation::NotChecked => (
            "Регистрация после попытки не проверялась",
            "Нет принятого наблюдения состояния выбранной регистрации после процесса.",
        ),
        StandardRegistrationObservation::Present => (
            "Выбранная регистрация наблюдалась после процесса",
            "В сохранённой проверке точная выбранная регистрация присутствовала. Состояние других регистраций и файлов не установлено.",
        ),
        StandardRegistrationObservation::Absent => (
            "Выбранная регистрация не наблюдалась после процесса",
            "Повторные квалифицированные проверки точной собственной записи подтвердили её отсутствие в тот момент. Это не доказательство полного удаления приложения или отсутствия иных объектов.",
        ),
        StandardRegistrationObservation::Unavailable => (
            "Наблюдение регистрации недоступно",
            "Состояние точной выбранной регистрации после процесса не подтверждено.",
        ),
    }
}

fn value_fact(label: &'static str, value: impl Into<SharedString>, palette: Palette) -> Div {
    fact(label, &value.into(), palette)
}

/// Presentation defense matching the domain's strict safe-display boundary;
/// the owner separately gates every actual request before this component.
fn safe_display_label(value: &str, max_units: usize) -> bool {
    !value.is_empty() && !value.trim().is_empty()
        && value.encode_utf16().count()<=max_units
        && !value.to_ascii_lowercase().contains("s-1-")
        && value.chars().all(|c| !c.is_control() && !matches!(c,'\u{061c}'|'\u{200e}'|'\u{200f}'|'\u{2028}'..='\u{202e}'|'\u{2066}'..='\u{2069}'))
}

/// Do not truncate or alter the exact safe endpoint or actual signer label.
fn exact_fact(label: &'static str, value: &SharedString, palette: Palette) -> Div {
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
                .children(parts.into_iter().map(|part| {
                    TextStyle::Technical.apply(div().flex_none().whitespace_normal().child(part))
                })),
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exit_zero_and_selected_registration_absence_remain_separate_facts() {
        assert_eq!(
            process_summary(&StandardProcessOutcome::Exited { code: 0 }).0,
            "Получен код завершения процесса"
        );
        assert_eq!(
            registration_summary(StandardRegistrationObservation::Absent).0,
            "Выбранная регистрация не наблюдалась после процесса"
        );
        assert!(safe_display_label("Synthetic signer", 1024));
        assert!(!safe_display_label("Synthetic S-1-0", 1024));
        assert!(!safe_display_label("Synthetic\u{202e} signer", 1024));
        assert!(!safe_display_label("", 1024));
        assert!(observation_requires_reconciliation(None));
        let mut observation = StandardExecutionData {
            process: StandardProcessOutcome::Exited { code: 0 },
            registration: StandardRegistrationObservation::Present,
            started_at: None,
            finished_at: None,
        };
        assert!(observation_requires_reconciliation(Some(&observation)));
        observation.registration = StandardRegistrationObservation::Absent;
        assert!(!observation_requires_reconciliation(Some(&observation)));
        observation.process = StandardProcessOutcome::Exited { code: 1 };
        assert!(observation_requires_reconciliation(Some(&observation)));
    }
}
