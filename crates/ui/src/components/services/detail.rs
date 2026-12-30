//! Selected catalogue record and explicitly requested configuration metadata.
//! No process IDs, native command strings, raw account/dependency names or paths.
use super::{
    ServiceKind, ServiceRowData, ServiceState, binary_leaf_safe, exact_fact, fact, key_safe,
    notice, section,
};
use crate::theme::{ColorRole as C, Palette, TextStyle};
use gpui::{Div, ParentElement, SharedString, Styled, div};

pub fn service_selected_panel(
    data: &ServiceRowData,
    finished_at: Option<SharedString>,
    palette: Palette,
) -> Div {
    section("Выбранная запись каталога",palette)
        .child(exact_fact("Отображаемое имя",data.safe_display(),palette))
        .child(exact_fact("Точный ключ SCM",data.safe_key(),palette))
        .child(fact("Тип службы",data.kind.label(),palette))
        .child(fact("Состояние при наблюдении",data.state.label(),palette))
        .child(fact("Окончание наблюдения каталога",finished_at.unwrap_or_else(||"Не зафиксировано".into()),palette))
        .child(notice("Конфигурация не следует из списка", "Состояние получено при ограниченном перечислении SCM, не является текущим непрерывным статусом. Настройки запуска, сведения об учётной записи и зависимости не определяются по этой строке; проверка конфигурации требует отдельного запроса.",false,palette))
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child("Защита и принадлежность приложению не подтверждены. Управление, запуск, остановка, отключение, изменение или удаление службы недоступны.")))
}

pub fn service_config_consent_panel(data: &ServiceRowData, palette: Palette) -> Div {
    section("Отдельное чтение конфигурации службы",palette)
        .child(exact_fact("Точный выбранный ключ SCM",data.safe_key(),palette))
        .child(notice("Только выбранная запись, только чтение", "После отдельного согласия выполняются до двух пар запросов точного ключа уже наблюдавшейся обычной службы Win32: в каждой паре сначала состояние, затем конфигурация (до двух запросов каждого вида; фиксированный буфер конфигурации 8 КиБ на вызов). Срок 20 с кооперативно, включая заключительную проверку текущей области; ответ Windows может задержать завершение. Первая и повторная проверки состояния могут различаться; настройки относятся к конфигурации последующего запуска, не к фактически работающему образу и не прогнозу следующего запуска.",false,palette))
        .child(TextStyle::Body.apply(div().whitespace_normal().child("Windows может временно вернуть строки конфигурации. Из них допускаются только тип запуска, категория учётной записи, число записей зависимостей, безопасное имя файла .exe без пути и факт наличия аргументов при пригодном имени. Полная команда, путь, имена учётных записей, PID, аргументы, имена зависимостей и содержимое файлов не отображаются и не сохраняются. Файлы не открываются, служба и процесс не запускаются.")))
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child("До 128 записей зависимостей (в том числе групп), без обхода и графа связей. Результат только в памяти текущего сеанса и выбранной записи. Другие службы не читаются по ссылкам; принадлежность, защита, право запуска/отключения и последствия изменений не определяются.")))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceConfigStatus {
    Observed,
    Changed,
    NotFound,
    Unavailable,
    AccessDenied,
    Unsupported,
    Cancelled,
    Limit,
    OwnerChanged,
    InvalidMetadata,
    Stale,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceStartup {
    Automatic,
    Demand,
    Disabled,
}
impl ServiceStartup {
    const fn label(self) -> &'static str {
        match self {
            Self::Automatic => "Автоматический (отложенный режим не проверялся)",
            Self::Demand => "По запросу",
            Self::Disabled => "Отключён в конфигурации",
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceAccount {
    LocalSystem,
    LocalService,
    NetworkService,
    Other,
}
impl ServiceAccount {
    const fn label(self) -> &'static str {
        match self {
            Self::LocalSystem => "LocalSystem",
            Self::LocalService => "LocalService",
            Self::NetworkService => "NetworkService",
            Self::Other => "Другой тип учётной записи (имя не отображается)",
        }
    }
}
#[derive(Clone)]
pub struct ServiceConfigObservationData {
    pub kind: ServiceKind,
    pub state_before: ServiceState,
    pub state_after: ServiceState,
    pub startup: Option<ServiceStartup>,
    pub account: Option<ServiceAccount>,
    pub dependency_count: u16,
    pub binary_leaf: Option<SharedString>,
    pub arguments_present: Option<bool>,
}
impl ServiceConfigObservationData {
    fn valid(&self) -> bool {
        self.dependency_count <= 128
            && self.binary_leaf.is_some() == self.arguments_present.is_some()
            && self
                .binary_leaf
                .as_ref()
                .is_none_or(|leaf| binary_leaf_safe(leaf.as_ref()))
    }
}
#[derive(Clone)]
pub struct ServiceConfigData {
    pub key: Option<SharedString>,
    pub status: ServiceConfigStatus,
    pub started_at: Option<SharedString>,
    pub finished_at: Option<SharedString>,
    pub status_calls: u8,
    pub config_calls: u8,
    pub observation: Option<ServiceConfigObservationData>,
}

pub fn service_config_report_panel(data: &ServiceConfigData, palette: Palette) -> Div {
    let key = data.key.as_ref().filter(|key| key_safe(key.as_ref()));
    let panel = section("Наблюдение конфигурации службы", palette)
        .child(exact_fact("Точный ключ SCM", key, palette))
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
            "Фактические запросы",
            format!(
                "Состояние: {} · конфигурация: {}",
                data.status_calls, data.config_calls
            ),
            palette,
        ));
    let observation=match(data.status,&data.observation){
        (ServiceConfigStatus::Observed,Some(obs)) if key.is_some()&&data.started_at.is_some()&&data.finished_at.is_some()&&data.status_calls==2&&data.config_calls==2&&obs.valid()=>obs,
        (ServiceConfigStatus::Observed,_)|(_,Some(_))=>return panel.child(notice("Согласованные метаданные не предоставлены","Проекция результата неполная или противоречивая; подтверждённая конфигурация не показывается.",true,palette)),
        (status,None)=>{let(title,detail)=failure(status);return panel.child(notice(title,detail,true,palette));}
    };
    let panel=panel.child(notice("Метаданные конфигурации получены","Две согласованные проверки конфигурации выбранного точного ключа. Первая и повторная проверки состояния — самостоятельные факты; они не обязаны совпадать с наблюдением каталога или друг с другом.",false,palette))
        .child(fact("Тип службы",observation.kind.label(),palette))
        .child(fact("Первая проверка состояния",observation.state_before.label(),palette))
        .child(fact("Повторная проверка состояния",observation.state_after.label(),palette))
        .child(fact("Настройка типа запуска",observation.startup.map_or("Не определена",ServiceStartup::label),palette))
        .child(fact("Категория учётной записи",observation.account.map_or("Не определена",ServiceAccount::label),palette))
        .child(fact("Записей зависимостей в конфигурации",observation.dependency_count.to_string(),palette))
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child("В число зависимостей входят групповые ссылки. Их наличие и состояние объектов не проверялись; это не граф зависимостей.")))
        .child(exact_fact("Имя EXE из конфигурации (без пути)",observation.binary_leaf.as_ref(),palette))
        .child(fact("Наличие аргументов",match observation.arguments_present{Some(true)=>"Обнаружены, значения не отображаются",Some(false)=>"Не обнаружены в пригодной ссылке",None=>"Не определено"},palette));
    panel.child(notice("Это настройки последующего запуска, не работающий образ", "Следующий фактический запуск, отложенный автоматический режим, физический образ процесса, подпись, исключительная принадлежность и защита не проверены. Ни имя EXE, ни категория учётной записи не дают разрешение изменения или остановки. Все действия над службой недоступны.",true,palette))
}

fn failure(status: ServiceConfigStatus) -> (&'static str, &'static str) {
    match status {
        ServiceConfigStatus::Observed => (
            "Наблюдение не предоставлено",
            "Подтверждённая конфигурация отсутствует.",
        ),
        ServiceConfigStatus::Changed => (
            "Сведения изменились",
            "Конфигурация или обязательный контекст проверки не совпали; результат не принят.",
        ),
        ServiceConfigStatus::NotFound => (
            "Выбранная запись не найдена при запросе",
            "Новый запрос не подтвердил точную запись; это не доказательство удаления службы.",
        ),
        ServiceConfigStatus::Unavailable => (
            "Конфигурация недоступна",
            "Пригодные сведения выбранной службы не получены.",
        ),
        ServiceConfigStatus::AccessDenied => (
            "Отказано в доступе",
            "Чтение выбранной конфигурации не удалось; повышение прав не выполняется.",
        ),
        ServiceConfigStatus::Unsupported => (
            "Способ проверки не поддерживается",
            "Текущая среда или конфигурация не предоставляет поддерживаемый способ чтения.",
        ),
        ServiceConfigStatus::Cancelled => (
            "Проверка отменена",
            "Новый результат не принят; состояние службы не выводится по отмене.",
        ),
        ServiceConfigStatus::Limit => (
            "Достигнут предел проверки",
            "Пригодное наблюдение не получено в установленных пределах.",
        ),
        ServiceConfigStatus::OwnerChanged => (
            "Область текущего пользователя изменилась",
            "Результат прежней области не принят и не отображается.",
        ),
        ServiceConfigStatus::InvalidMetadata => (
            "Некорректные метаданные",
            "Результат не прошёл обязательную проверку и не принят.",
        ),
        ServiceConfigStatus::Stale => (
            "Выбранная запись устарела",
            "Каталог, выбранная строка или область изменились; прежний результат не подтверждён.",
        ),
    }
}
