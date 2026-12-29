//! Read-only selected registered uninstall-provider preflight. No executable
//! command, physical identifier, raw registry value, path, or action is present.

use gpui::{Div, ParentElement, SharedString, Styled, div};

use crate::theme::{ColorRole as C, Palette, TextStyle};

use super::{PlanReviewTone as Tone, fact, notice, section};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum UninstallProviderKind {
    MsiProductState,
    ArpStandard,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum UninstallProviderStatus {
    Observed,
    Changed,
    OwnerChanged,
    Unavailable,
    Unsupported,
    Cancelled,
    Limit,
    InvalidMetadata,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum UninstallMsiContext {
    Machine,
    CurrentUserManaged,
    CurrentUserUnmanaged,
}

impl UninstallMsiContext {
    const ALL: [Self; 3] = [
        Self::Machine,
        Self::CurrentUserManaged,
        Self::CurrentUserUnmanaged,
    ];

    const fn label(self) -> &'static str {
        match self {
            Self::Machine => "Установка для компьютера (Machine)",
            Self::CurrentUserManaged => "Текущий пользователь (UserManaged)",
            Self::CurrentUserUnmanaged => "Текущий пользователь (UserUnmanaged)",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum UninstallMsiState {
    Installed,
    Advertised,
    UnknownProduct,
    AccessDenied,
    Unavailable,
    InvalidMetadata,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum UninstallMsiResolution {
    SelectedInstalledOnlyAmongSampled,
    SelectedNotInstalled,
    Ambiguous,
    Incomplete,
}

#[derive(Clone)]
pub struct UninstallMsiData {
    pub selected: UninstallMsiContext,
    /// Same canonical order as the native two-sweep observation.
    pub states: [UninstallMsiState; 3],
    pub api_attempts: u8,
    pub resolution: UninstallMsiResolution,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum UninstallFlagState {
    Missing,
    False,
    True,
    Unavailable,
    Invalid,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum UninstallValueMetadata {
    Missing,
    Present { registry_type: u32, byte_count: u32 },
    Unavailable,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum UninstallCommandStatus {
    NotReadProtected,
    NotReadFlagsUnavailable,
    NotReadMsiClaim,
    NoEligibleObservedFile,
    Missing,
    WrongType,
    TooLarge,
    Malformed,
    Unavailable,
    UnsupportedPath,
    NoMatchedObservedFile,
    PhysicalUnavailableOrMismatch,
    MatchedMetadata,
}

#[derive(Clone)]
pub struct UninstallArpData {
    pub system_component: UninstallFlagState,
    pub no_remove: UninstallFlagState,
    pub windows_installer: UninstallFlagState,
    pub standard: UninstallValueMetadata,
    pub quiet: UninstallValueMetadata,
    pub command: UninstallCommandStatus,
    /// Only the already-known local graph ObjectId, never a path/FileIdentity.
    pub matched_object: Option<SharedString>,
    pub arguments_present: Option<bool>,
    pub command_reads: u8,
    pub command_bytes_read: u64,
}

#[derive(Clone)]
pub enum UninstallProviderObservationData {
    Msi(UninstallMsiData),
    Arp(UninstallArpData),
}

#[derive(Clone)]
pub struct UninstallPreflightData {
    pub provider: UninstallProviderKind,
    pub started_at: Option<SharedString>,
    pub finished_at: Option<SharedString>,
    pub status: UninstallProviderStatus,
    pub observation: Option<UninstallProviderObservationData>,
}

/// The selected current sealed review and exact binding are checked by the
/// caller before it can request a native read. This panel has no actions.
pub fn uninstall_preflight_consent_panel(
    kind: UninstallProviderKind,
    application: SharedString,
    scope: SharedString,
    palette: Palette,
) -> Div {
    let body = section("Предварительная проверка штатного поставщика удаления", palette)
        .child(notice(
            "Отдельное согласие на чтение",
            "Проверяется только выбранное приложение из актуального сохранённого черновика и его область регистрации. Это проверка метаданных, не запуск деинсталлятора и не подтверждение удаления. Без повышения прав, без чтения других профилей или выполнения действий.",
            Tone::Info,
            palette,
        ))
        .child(value_fact("Приложение", application, palette))
        .child(value_fact("Область", scope, palette));
    let body = match kind {
        UninstallProviderKind::MsiProductState => body.child(notice(
            "Windows Installer · ProductState",
            "Для того же точного идентификатора продукта выполняются два фиксированных обхода трёх контекстов: Machine, UserManaged и UserUnmanaged только текущего пользователя. Всего шесть запросов к API, без перечисления других продуктов и пользователей. Проверяется только выбранный ProductCode; отрицательный ответ относится только к своему контексту.",
            Tone::Neutral,
            palette,
        )),
        UninstallProviderKind::ArpStandard => body.child(notice(
            "Запись стандартного удаления (ARP)",
            "Читаются фиксированные признаки SystemComponent, NoRemove, WindowsInstaller и метаданные UninstallString/QuietUninstallString точной выбранной регистрации. Текст стандартного REG_SZ до 64 КиБ читается временно дважды только при допустимых признаках и ранее наблюдённых подходящих файлах из того же графа. Содержимое QuietUninstallString не читается. При совпадении ссылки с известным .exe также временно повторно читается буквальное InstallLocation; проверяются метаданные прежних корня и файла: физическая идентичность, владелец, ACL и размеры файла. Содержимое файлов и списки соседних элементов не читаются; новый или неподтверждённый путь из строки не открывается. Команда, путь и аргументы не показываются, не сохраняются и не выполняются.",
            Tone::Neutral,
            palette,
        )),
    };
    body.child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child(
        "Срок до 20 с кооперативно и не дольше срока действующего черновика; ожидание Windows может продолжаться дольше и задержать другие запросы локального каталога. Результат только в памяти текущей проверки, без записи в базу или журнал. Ни результат API, ни совпадение метаданных не подтверждают подпись, исключительное владение, безопасность удаления или разрешение запуска.",
    )))
}

/// Render only a successfully observed, matching provider projection, or a
/// typed non-observation. No stale payload is presented as current evidence.
pub fn uninstall_preflight_report_panel(data: &UninstallPreflightData, palette: Palette) -> Div {
    let panel = section("Результат проверки штатного поставщика", palette)
        .child(value_fact(
            "Способ",
            match data.provider {
                UninstallProviderKind::MsiProductState => "Windows Installer · ProductState",
                UninstallProviderKind::ArpStandard => "Стандартная запись удаления (ARP)",
            },
            palette,
        ))
        .child(value_fact(
            "Начало наблюдения",
            data.started_at
                .clone()
                .unwrap_or_else(|| "Не зафиксировано".into()),
            palette,
        ))
        .child(value_fact(
            "Окончание наблюдения",
            data.finished_at
                .clone()
                .unwrap_or_else(|| "Не зафиксировано".into()),
            palette,
        ));
    if data.status != UninstallProviderStatus::Observed {
        let (title, detail) = failure(data.status);
        return panel.child(notice(title, detail, Tone::Warning, palette));
    }
    let observation = match (data.provider, &data.observation) {
        (
            UninstallProviderKind::MsiProductState,
            Some(UninstallProviderObservationData::Msi(msi)),
        ) => msi_panel(msi, palette),
        (UninstallProviderKind::ArpStandard, Some(UninstallProviderObservationData::Arp(arp))) => {
            if arp.command == UninstallCommandStatus::MatchedMetadata
                && (arp.matched_object.is_none() || arp.arguments_present.is_none())
            {
                return panel.child(notice(
                    "Подтверждённое сопоставление не предоставлено",
                    "Сведения об известном объекте или наличии аргументов отсутствуют; результат не подтверждён.",
                    Tone::Warning,
                    palette,
                ));
            }
            arp_panel(arp, palette)
        }
        _ => {
            return panel.child(notice(
                "Наблюдение не предоставлено",
                "Нет согласованных сведений выбранного поставщика; результат не подтверждён.",
                Tone::Warning,
                palette,
            ));
        }
    };
    panel.child(notice(
        "Наблюдение метаданных получено",
        "Получены согласованные сведения выбранного поставщика на момент проверки. Они не подтверждают безопасность запуска или удаления, не выдают разрешение действия и не заменяют проверки актуальности.",
        Tone::Info,
        palette,
    )).child(observation).child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child(
        "Удаление не выполнялось. Подпись, исключительное владение, последствия для зависимостей и разрешение исполнения не проверены. Отсутствие результата не является доказательством удаления приложения.",
    )))
}

fn failure(status: UninstallProviderStatus) -> (&'static str, &'static str) {
    match status {
        UninstallProviderStatus::Observed => {
            ("Наблюдение не предоставлено", "Нет пригодных сведений.")
        }
        UninstallProviderStatus::Changed => (
            "Сведения изменились",
            "Стабильный контекст или исходные сведения не совпали при повторной проверке; результат не принят.",
        ),
        UninstallProviderStatus::OwnerChanged => (
            "Область текущего пользователя изменилась",
            "Результат текущего наблюдения не принят; чужие сведения не показываются.",
        ),
        UninstallProviderStatus::Unavailable => (
            "Проверка недоступна",
            "Не получено пригодного наблюдения; это не подтверждает отсутствие поставщика.",
        ),
        UninstallProviderStatus::Unsupported => (
            "Проверка не поддерживается",
            "Эта среда не предоставляет поддерживаемый способ проверки.",
        ),
        UninstallProviderStatus::Cancelled => (
            "Проверка отменена",
            "Новые сведения не приняты. Удаление не выполнялось.",
        ),
        UninstallProviderStatus::Limit => (
            "Достигнут предел проверки",
            "Пригодное подтверждённое наблюдение не получено.",
        ),
        UninstallProviderStatus::InvalidMetadata => (
            "Некорректные данные проверки",
            "Метаданные не прошли проверку; результат не принят.",
        ),
    }
}

fn msi_panel(msi: &UninstallMsiData, palette: Palette) -> Div {
    let (label, detail, tone) = match msi.resolution {
        UninstallMsiResolution::SelectedInstalledOnlyAmongSampled => (
            "Установленный продукт только в выбранном проверенном контексте",
            "Два других проверенных контекста не сообщили установленного или заявленного продукта. Это не проверка всех профилей и не разрешение запуска Windows Installer.",
            Tone::Info,
        ),
        UninstallMsiResolution::SelectedNotInstalled => (
            "Установленное состояние в выбранном контексте не подтверждено",
            "Выбранный контекст сообщил заявленный (Advertised) либо неизвестный продукт. Это не доказательство удаления приложения или отсутствия в других контекстах.",
            Tone::Warning,
        ),
        UninstallMsiResolution::Ambiguous => (
            "Неоднозначность контекста",
            "Другой проверенный контекст сообщил установленный или заявленный продукт; единственный установленный контекст не подтверждён.",
            Tone::Warning,
        ),
        UninstallMsiResolution::Incomplete => (
            "Неполные сведения о контекстах",
            "Один или несколько ответов недоступны либо непригодны. Установленный контекст нельзя подтвердить как единственный.",
            Tone::Warning,
        ),
    };
    section("Windows Installer: состояния по контекстам", palette)
        .child(value_fact("Выбранный контекст", msi.selected.label(), palette))
        .child(value_fact("Фактические запросы к API", msi.api_attempts.to_string(), palette))
        .children(UninstallMsiContext::ALL.into_iter().zip(msi.states).map(|(context,state)| {
            let label = match state {
                UninstallMsiState::Installed => "Установленное состояние (5)",
                UninstallMsiState::Advertised => "Заявленное состояние (1, Advertised)",
                UninstallMsiState::UnknownProduct => "ERROR_UNKNOWN_PRODUCT в этом контексте",
                UninstallMsiState::AccessDenied => "Отказано в доступе",
                UninstallMsiState::Unavailable => "Ответ недоступен",
                UninstallMsiState::InvalidMetadata => "Некорректные сведения",
            };
            value_fact(context.label(), label, palette)
        }))
        .child(notice(label, detail, tone, palette))
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child(
            "Два согласованных обхода точного продукта; чужие пользовательские контексты не проверялись. Состояние ProductState не является подтверждением существования исполняемого файла, физической установки или результата удаления.",
        )))
}

fn arp_panel(arp: &UninstallArpData, palette: Palette) -> Div {
    let (title, detail, tone) = command_result(arp.command);
    let mut panel=section("Стандартная запись удаления (ARP)",palette)
        .child(value_fact("SystemComponent", flag_label(arp.system_component),palette))
        .child(value_fact("NoRemove", flag_label(arp.no_remove),palette))
        .child(value_fact("WindowsInstaller", flag_label(arp.windows_installer),palette))
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child(
            "Отсутствие или ложное значение отдельного признака не доказывает отсутствие защиты либо право удаления.",
        )))
        .child(value_fact("UninstallString · отображаемые метаданные", value_label(arp.standard), palette))
        .child(value_fact("QuietUninstallString · только метаданные", value_label(arp.quiet), palette))
        .child(value_fact("Успешные чтения стандартной строки",arp.command_reads.to_string(),palette))
        .child(value_fact("Прочитано байтов стандартной строки",arp.command_bytes_read.to_string(),palette))
        .child(notice(title,detail,tone,palette));
    if arp.command == UninstallCommandStatus::MatchedMetadata {
        if let (Some(object), Some(arguments)) = (&arp.matched_object, arp.arguments_present) {
            panel = panel
                .child(fact(
                    "Сопоставленный ObjectId из прежнего графа",
                    object,
                    palette,
                ))
                .child(value_fact(
                    "Присутствие аргументов",
                    if arguments {
                        "Обнаружены; значения не отображаются"
                    } else {
                        "Не обнаружены"
                    },
                    palette,
                ));
        } else {
            panel = panel.child(notice("Подтверждённое сопоставление не предоставлено", "Сведения об известном объекте или наличии аргументов отсутствуют; запуск недоступен.", Tone::Warning,palette));
        }
    }
    panel.child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child(
        "Счётчики относятся только к успешным временным чтениям стандартной строки, не ко всем обращениям проверки. Тихая строка проверялась только по метаданным; текст, путь и аргументы не сохранены. Совпадение относится к известному наблюдению .exe, не является проверкой подписи или разрешением выполнения.",
    )))
}

const fn flag_label(flag: UninstallFlagState) -> &'static str {
    match flag {
        UninstallFlagState::Missing => "Значение отсутствует",
        UninstallFlagState::False => "Записано: нет",
        UninstallFlagState::True => "Записано: да",
        UninstallFlagState::Unavailable => "Недоступно",
        UninstallFlagState::Invalid => "Некорректные данные",
    }
}

fn value_label(metadata: UninstallValueMetadata) -> SharedString {
    match metadata {
        UninstallValueMetadata::Missing => "Значение отсутствует".into(),
        UninstallValueMetadata::Unavailable => "Метаданные недоступны".into(),
        UninstallValueMetadata::Present {
            registry_type,
            byte_count,
        } => {
            if registry_type == 1 {
                format!("Присутствует · REG_SZ (1) · {byte_count} Б").into()
            } else {
                format!("Присутствует · тип реестра {registry_type} · {byte_count} Б").into()
            }
        }
    }
}

fn command_result(status: UninstallCommandStatus) -> (&'static str, &'static str, Tone) {
    match status {
        UninstallCommandStatus::NotReadProtected => (
            "Стандартная строка не прочитана: защитный признак",
            "SystemComponent или NoRemove блокирует дальнейшее чтение строки.",
            Tone::Warning,
        ),
        UninstallCommandStatus::NotReadFlagsUnavailable => (
            "Стандартная строка не прочитана: признаки не подтверждены",
            "Данные одного из необходимых признаков недоступны или некорректны.",
            Tone::Warning,
        ),
        UninstallCommandStatus::NotReadMsiClaim => (
            "Стандартная строка не прочитана: признак WindowsInstaller",
            "Запись сообщает WindowsInstaller. Текст стандартной строки в этом режиме не читается; MSI-установка по этому признаку не подтверждается.",
            Tone::Warning,
        ),
        UninstallCommandStatus::NoEligibleObservedFile => (
            "Стандартная строка не прочитана: нет подходящего прежнего объекта",
            "В согласованном графе не оказалось допустимого ранее наблюдавшегося .exe. Это не доказательство отсутствия файла.",
            Tone::Warning,
        ),
        UninstallCommandStatus::Missing => (
            "Стандартное значение отсутствует",
            "Наблюдение точной регистрации не обнаружило UninstallString. Это не доказательство удаления приложения.",
            Tone::Warning,
        ),
        UninstallCommandStatus::WrongType => (
            "Тип стандартного значения не поддерживается",
            "Допускается только REG_SZ. Содержимое не прочитано.",
            Tone::Warning,
        ),
        UninstallCommandStatus::TooLarge => (
            "Стандартное значение превышает лимит",
            "Размер превышает 64 КиБ; содержимое не прочитано.",
            Tone::Warning,
        ),
        UninstallCommandStatus::Malformed => (
            "Некорректное стандартное значение",
            "Размер или формат не прошёл проверку; пригодное сопоставление не получено.",
            Tone::Warning,
        ),
        UninstallCommandStatus::Unavailable => (
            "Метаданные стандартного значения недоступны",
            "Запись не подтверждена; содержимое не используется.",
            Tone::Warning,
        ),
        UninstallCommandStatus::UnsupportedPath => (
            "Форма ссылки не поддерживается",
            "Временное значение не соответствует узко поддерживаемой форме пути. Путь из него не открывался.",
            Tone::Warning,
        ),
        UninstallCommandStatus::NoMatchedObservedFile => (
            "Нет совпадения с прежним наблюдением",
            "Не найден точный допустимый объект в согласованном графе. Новый путь не открывался.",
            Tone::Warning,
        ),
        UninstallCommandStatus::PhysicalUnavailableOrMismatch => (
            "Физическое совпадение не подтверждено",
            "Не удалось подтвердить актуальное совпадение прежнего наблюдавшегося объекта; возможная ссылка не принимается.",
            Tone::Warning,
        ),
        UninstallCommandStatus::MatchedMetadata => (
            "Метаданные сопоставлены с прежним объектом",
            "Временное стандартное значение сопоставлено с точным ранее наблюдавшимся объектом и подтверждено совпадение метаданных. Это исключительно наблюдение, не проверка подписи, доверия или разрешение запуска.",
            Tone::Info,
        ),
    }
}

fn value_fact(label: &'static str, value: impl Into<SharedString>, palette: Palette) -> Div {
    fact(label, &value.into(), palette)
}
