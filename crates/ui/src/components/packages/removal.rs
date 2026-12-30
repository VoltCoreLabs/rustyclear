//! Explicit selected current-user package removal inspection. The ordinary
//! application does not qualify execution; this module exposes no action.
mod history;

pub use history::{
    PackageRemovalAttemptData, PackageRemovalDispatch, PackageRemovalEffectsData,
    PackageRemovalExecutionData, PackageRemovalNoDispatchReason, PackageRemovalPostState,
    package_removal_attempt_panel,
};

use super::{fact, notice, section};
use crate::theme::{ColorRole as C, Palette, Spacing, TextStyle};
use gpui::{Div, ParentElement, SharedString, Styled, div};
use unicode_segmentation::UnicodeSegmentation;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PackageRemovalStatus {
    StandaloneObserved,
    NotRegistered,
    ProtectedOrUnknown,
    FamilyNotUnique,
    RelatedPackages,
    Changed,
    Unavailable,
    AccessDenied,
    InvalidMetadata,
    Limit,
    Cancelled,
    OwnerChanged,
    Unsupported,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PackageRemovalRegistration {
    NotChecked,
    ExactPresent,
    ExactAbsent,
    Unavailable,
    Changed,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PackageRemovalSignature {
    Unknown,
    None,
    Developer,
    Enterprise,
    Store,
    System,
}
#[derive(Clone, PartialEq, Eq)]
pub struct PackageRemovalFactsData {
    pub version: Option<SharedString>,
    pub architecture: Option<SharedString>,
    pub framework: Option<bool>,
    pub resource: Option<bool>,
    pub bundle: Option<bool>,
    pub optional: Option<bool>,
    pub development: Option<bool>,
    pub stub: Option<bool>,
    pub partially_staged: Option<bool>,
    pub deployment_in_progress: Option<bool>,
    pub servicing: Option<bool>,
    pub status_ok: Option<bool>,
    pub signature: PackageRemovalSignature,
}
#[derive(Clone, PartialEq, Eq)]
pub struct PackageRemovalSampleData {
    pub registration: PackageRemovalRegistration,
    pub facts: Option<PackageRemovalFactsData>,
    pub family_examined: u32,
    pub family_complete: bool,
    pub graph_examined: u32,
    pub graph_complete: bool,
    pub head_flags: Option<u32>,
}
#[derive(Clone)]
pub struct PackageRemovalReviewData {
    pub name: SharedString,
    pub full_name: SharedString,
    pub family_name: SharedString,
    pub status: PackageRemovalStatus,
    pub started_at: Option<SharedString>,
    pub finished_at: Option<SharedString>,
    pub samples: [PackageRemovalSampleData; 2],
    /// Genuine separate qualification only; never inferred from sampled facts.
    pub launch_qualified: bool,
}

/// Separate explicit read-only request for the exact currently selected own
/// package. The owner verifies the selection and scope before native reading.
pub fn package_removal_consent_panel(
    name: SharedString,
    full_name: SharedString,
    pfn: SharedString,
    palette: Palette,
) -> Div {
    section("Предварительная проверка удаления пакета",palette)
        .child(notice("Только чтение точной регистрации текущего пользователя","После отдельного запроса проверяется выбранная точная регистрация пакета и ограниченные повторные сведения о её семействе и связанном графе. Другие профили, все пользователи, будущие профили, ручное удаление папок и системных баз не входят в область.",false,palette))
        .child(identity_panel(&name,&full_name,&pfn,palette))
        .child(TextStyle::Body.apply(div().whitespace_normal().child("До двух свежих проверок за общий срок 20 с кооперативно; ответ Windows может занять дольше. Точный HEAD BASIC и выбранная регистрация WinRT сверяются по Name, FullName, PFN и фактическим признакам. В точном семействе запрашиваются типы Main, Framework, Resource, Bundle, Xap и Optional; обнаружение второй записи останавливает проверку семейства без чтения её идентичности. Более широкий граф BASIC запрашивает HEAD, DIRECT, RESOURCE, BUNDLE, OPTIONAL, RELATED, STATIC, DYNAMIC и HOSTRUNTIME: до 641 возвращённого заголовка и 2 МиБ буфера на выборку, с проверкой только точного HEAD. Возвращённые Windows ограниченные буферы могут содержать строки других записей. Другие записи показываются только счётчиками; их имена, идентификаторы и пути не извлекаются из возвращённого буфера и не отображаются. Отсутствие других наблюдавшихся записей не доказывает отсутствие зависимостей или возможность удаления.")))
        .child(notice("Возможные последствия отдельного будущего удаления средствами Windows","Система может завершить связанные приложения, удалить данные выбранного пакета текущего пользователя и неиспользуемые зависимости. Нельзя обещать сохранение пользовательских данных, полное удаление файлов или возможность отката. После передачи запроса Windows отмена ожидания не отменяет сам запрос удаления.",true,palette))
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child("Текущее согласие относится только к предварительному чтению метаданных; пояснение возможных последствий не означает согласие на будущее удаление. Удаление, deprovisioning, ремонт, повторное развёртывание, очистка и создание намерения удаления не выполняются. Для будущего выполнения обязательны отдельная квалификация и отдельное явное согласие.")))
}

fn proof_status(status: PackageRemovalStatus) -> (&'static str, &'static str, bool) {
    match status {
        PackageRemovalStatus::StandaloneObserved => (
            "В ограниченных наблюдениях другие записи не получены",
            "Две согласованные проверки точной регистрации, семейства и поддерживаемого графа не сообщили других записей в проверенной области. Это не отсутствие всех зависимостей, не доказательство отсутствия защиты и не подтверждение возможности удаления.",
            false,
        ),
        PackageRemovalStatus::NotRegistered => (
            "Точная выбранная регистрация не подтверждена",
            "В наблюдении выбранная точная регистрация не найдена; это не подтверждает полного удаления пакета, файлов или других регистраций.",
            true,
        ),
        PackageRemovalStatus::ProtectedOrUnknown => (
            "Защитные признаки или неизвестные сведения",
            "Не подтверждены обязательные признаки допустимой регистрации; неизвестные сведения не считаются отсутствием защиты.",
            true,
        ),
        PackageRemovalStatus::FamilyNotUnique => (
            "Не подтверждена единственная запись семейства",
            "В ограниченной проверке семейства получены неоднозначные или дополнительные сведения; единственный выбранный экземпляр не подтверждён.",
            true,
        ),
        PackageRemovalStatus::RelatedPackages => (
            "Наблюдались другие связанные записи",
            "В ограниченной проверке графа обнаружены дополнительные записи. Их имена и пути не отображаются; это не полный граф зависимостей.",
            true,
        ),
        PackageRemovalStatus::Changed => (
            "Сведения изменились",
            "Первое и повторное наблюдения или обязательный контекст не совпали; результат не подтверждён.",
            true,
        ),
        PackageRemovalStatus::Unavailable => (
            "Проверка недоступна",
            "Пригодные сведения выбранной регистрации не получены.",
            true,
        ),
        PackageRemovalStatus::AccessDenied => (
            "Отказано в доступе",
            "Чтение выбранной области не подтверждено; повышение прав не выполняется.",
            true,
        ),
        PackageRemovalStatus::InvalidMetadata => (
            "Некорректные метаданные",
            "Результат не прошёл обязательные условия и не принят.",
            true,
        ),
        PackageRemovalStatus::Limit => (
            "Достигнут предел проверки",
            "Пригодное подтверждённое наблюдение не получено в установленных пределах.",
            true,
        ),
        PackageRemovalStatus::Cancelled => (
            "Проверка отменена",
            "Новый результат не принят; запрос удаления не выполнялся.",
            true,
        ),
        PackageRemovalStatus::OwnerChanged => (
            "Изменилась область текущего пользователя",
            "Прежние сведения не приняты. Чужие сведения или выводы о текущем пакете не отображаются.",
            true,
        ),
        PackageRemovalStatus::Unsupported => (
            "Способ проверки не поддерживается",
            "Текущая среда или тип выбранного пакета не предоставляет поддерживаемый способ проверки.",
            true,
        ),
    }
}

pub fn package_removal_review_panel(data: &PackageRemovalReviewData, palette: Palette) -> Div {
    let identity_valid = identity_safe(data.name.as_ref(), 50)
        && identity_safe(data.full_name.as_ref(), 127)
        && identity_safe(data.family_name.as_ref(), 64);
    if data.status == PackageRemovalStatus::OwnerChanged {
        let (title, detail, warning) = proof_status(data.status);
        return section("Результат проверки выбранного пакета", palette)
            .child(notice(title, detail, warning, palette))
            .child(notice(
                "Выполнение удаления недоступно",
                "Сведения прежней области не отображаются. Запрос удаления не выполняется.",
                true,
                palette,
            ));
    }
    let standalone_valid = identity_valid
        && data.started_at.is_some()
        && data.finished_at.is_some()
        && data.samples[0] == data.samples[1]
        && data.samples.iter().all(|sample| {
            sample.registration == PackageRemovalRegistration::ExactPresent
                && sample.facts.as_ref().is_some_and(|facts| {
                    facts.version.is_some()
                        && facts.architecture.is_some()
                        && [
                            facts.framework,
                            facts.resource,
                            facts.bundle,
                            facts.optional,
                            facts.development,
                            facts.stub,
                            facts.partially_staged,
                            facts.deployment_in_progress,
                            facts.servicing,
                        ]
                        .into_iter()
                        .all(|value| value == Some(false))
                        && facts.status_ok == Some(true)
                        && matches!(
                            facts.signature,
                            PackageRemovalSignature::Store | PackageRemovalSignature::Enterprise
                        )
                })
                && sample.family_complete
                && sample.graph_complete
                && sample.family_examined == 1
                && sample.graph_examined == 1
                && matches!(sample.head_flags, Some(0 | 0x80000))
        });
    let (title, detail, warning) = if data.status == PackageRemovalStatus::StandaloneObserved
        && !standalone_valid
    {
        (
            "Согласованное наблюдение не предоставлено",
            "Проекция результата неполная или противоречивая; отдельное отсутствие других записей не подтверждено.",
            true,
        )
    } else {
        proof_status(data.status)
    };
    let panel = section("Результат проверки выбранного пакета", palette)
        .child(identity_panel(
            &data.name,
            &data.full_name,
            &data.family_name,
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
        .child(sample_panel("Первая проверка", &data.samples[0], palette))
        .child(sample_panel(
            "Повторная проверка",
            &data.samples[1],
            palette,
        ));
    if data.launch_qualified
        && data.status == PackageRemovalStatus::StandaloneObserved
        && standalone_valid
    {
        panel.child(notice("Отдельная квалификация отмечена в результате","Эта панель является отчётом чтения, не командой удаления. Требуются отдельное действующее разрешение и явное подтверждение конкретной операции. Запуск из панели отсутствует.",false,palette))
    } else {
        panel.child(notice("Выполнение удаления недоступно","Отдельная квалификация выполнения не подтверждена. Проверка не создаёт операцию или намерение удаления и не разрешает запуск. Автоматический повтор, очистка, deprovisioning, ремонт и повторное развёртывание недоступны.",true,palette))
    }
}

fn sample_panel(title: &'static str, data: &PackageRemovalSampleData, palette: Palette) -> Div {
    let panel = section(title, palette)
        .child(fact(
            "Точная выбранная регистрация",
            match data.registration {
                PackageRemovalRegistration::NotChecked => "Не проверялась",
                PackageRemovalRegistration::ExactPresent => "Точная регистрация наблюдалась",
                PackageRemovalRegistration::ExactAbsent => {
                    "Точная регистрация не найдена при наблюдении"
                }
                PackageRemovalRegistration::Unavailable => "Наблюдение недоступно",
                PackageRemovalRegistration::Changed => "Сведения изменились",
            },
            palette,
        ))
        .child(fact(
            "Проверка семейства",
            format!(
                "Учтено записей семейства: {} · {}",
                data.family_examined,
                if data.family_complete {
                    "исчерпание выбранной выборки подтверждено"
                } else if data.family_examined >= 2 {
                    "проверка остановлена на второй записи"
                } else {
                    "исчерпание выборки не подтверждено"
                }
            ),
            palette,
        ))
        .child(fact(
            "Проверка связанного графа",
            format!(
                "Возвращено заголовков: {} · {}",
                data.graph_examined,
                if data.graph_complete {
                    "ограниченный счётчик и HEAD подтверждены"
                } else {
                    "согласованный результат графа не подтверждён"
                }
            ),
            palette,
        ))
        .child(fact(
            "Полученные признаки HEAD",
            data.head_flags.map_or_else(
                || "Не получены".to_owned(),
                |flags| format!("0x{flags:08X} ({flags})"),
            ),
            palette,
        ));
    let panel = if data.registration == PackageRemovalRegistration::ExactPresent {
        if let Some(facts) = &data.facts {
            panel.child(facts_panel(facts, palette))
        } else {
            panel.child(notice("Признаки пакета недоступны","В этом наблюдении не получены пригодные признаки; неизвестное не считается отрицательным.",true,palette))
        }
    } else {
        panel.child(notice("Признаки выбранного пакета не подтверждены","В этом наблюдении точная регистрация не подтверждена. Неизвестные сведения не заменяются ложными значениями или нулями.",true,palette))
    };
    panel.child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child("Счётчики относятся только к фактической ограниченной проверке. Возвращённые заголовки графа не означают проверку идентичностей других пакетов; имена, идентификаторы и пути других записей не извлекаются из возвращённых буферов и не отображаются. Даже согласованный ограниченный результат не доказывает отсутствие иных зависимостей.")))
}

fn flags(value: Option<bool>) -> &'static str {
    match value {
        Some(true) => "Да при наблюдении",
        Some(false) => "Нет при наблюдении",
        None => "Не получен",
    }
}
fn facts_panel(data: &PackageRemovalFactsData, palette: Palette) -> Div {
    let panel=section("Фактические признаки выбранного пакета",palette)
        .child(fact("Версия",data.version.clone().unwrap_or_else(||"Не определена".into()),palette))
        .child(fact("Архитектура",data.architecture.clone().unwrap_or_else(||"Не определена".into()),palette))
        .child(fact("Класс подписи по API",match data.signature{PackageRemovalSignature::Unknown=>"Не определён",PackageRemovalSignature::None=>"None",PackageRemovalSignature::Developer=>"Developer",PackageRemovalSignature::Enterprise=>"Enterprise",PackageRemovalSignature::Store=>"Store",PackageRemovalSignature::System=>"System"},palette))
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child("Класс подписи по API — не независимая проверка подписи, цепочки доверия или приобретения Store.")));
    panel.children([("Framework",data.framework),("Resource",data.resource),("Bundle",data.bundle),("Optional",data.optional),("Development",data.development),("Stub",data.stub),("Partially staged",data.partially_staged),("Deployment in progress",data.deployment_in_progress),("Servicing",data.servicing),("API Status OK",data.status_ok)].into_iter().map(|(label,value)|fact(label,flags(value),palette)))
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child("Отрицательный отдельный признак, OK по API или неизвестное состояние не подтверждают отсутствие защиты, работу приложения, сохранность данных или возможность удаления.")))
}

fn identity_safe(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && !value.to_ascii_lowercase().contains("s-1-")
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'~'))
}
fn identity_panel(
    name: &SharedString,
    full_name: &SharedString,
    family_name: &SharedString,
    palette: Palette,
) -> Div {
    section("Точная выбранная идентичность AppX/MSIX", palette)
        .child(identity_fact("Name", name, 50, palette))
        .child(identity_fact("Package Full Name", full_name, 127, palette))
        .child(identity_fact(
            "Package Family Name",
            family_name,
            64,
            palette,
        ))
        .child(fact(
            "Область",
            "Собственная регистрация текущего пользователя наблюдения",
            palette,
        ))
}
fn identity_fact(label: &'static str, value: &SharedString, max: usize, palette: Palette) -> Div {
    if !identity_safe(value.as_ref(), max) {
        return fact(label, "Не отображается", palette);
    }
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
