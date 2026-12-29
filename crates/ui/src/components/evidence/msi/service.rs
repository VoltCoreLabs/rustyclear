//! Read-only context for exact selected MSI machine-service observations.
//! Paths, arguments, raw account identifiers and process IDs are deliberately
//! absent; an SCM relation never grants ownership or service-control authority.

use gpui::{Div, ParentElement, SharedString, Styled, div};

use crate::theme::{ColorRole as C, Palette, Radius, Spacing, TextStyle};

use super::super::{EvidenceCoverageStatus, EvidenceOriginReason, fact, notice, section};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MsiTaskAnchorAvailability {
    UnavailableNoExactAnchor,
}

#[derive(Clone, Copy)]
pub struct MsiServiceCoverageData {
    pub status: EvidenceCoverageStatus,
    pub reason: EvidenceOriginReason,
    pub components: u32,
    pub service_locators: u32,
    pub eligible: u32,
    pub locator_attempts: u32,
    pub emitted: u32,
    pub api_attempts: u32,
    pub issues: u32,
    /// None while a terminal report has not supplied actual task capability.
    pub task_anchor: Option<MsiTaskAnchorAvailability>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MsiServiceOutcome {
    NotChecked,
    NoObservedRoot,
    NoExactTerminalLocator,
    UnsupportedLocator,
    LocatorUnavailable,
    ServiceUnavailable,
    UnsupportedConfig,
    NoMatchingObservedFile,
    Changed,
    Limit,
    ObservedService,
}

impl MsiServiceOutcome {
    const fn label(self) -> &'static str {
        match self {
            Self::NotChecked => "Не проверялось",
            Self::NoObservedRoot => "Нет подходящей файловой привязки",
            Self::NoExactTerminalLocator => "Нет точной конечной привязки",
            Self::UnsupportedLocator => "Неподдерживаемая привязка",
            Self::LocatorUnavailable => "Привязка недоступна",
            Self::ServiceUnavailable => "Служба недоступна",
            Self::UnsupportedConfig => "Неподдерживаемая конфигурация",
            Self::NoMatchingObservedFile => "Нет подтверждённого совпадения файла",
            Self::Changed => "Сведения изменились",
            Self::Limit => "Достигнут предел проверки",
            Self::ObservedService => "Метаданные службы получены",
        }
    }

    const fn detail(self) -> &'static str {
        match self {
            Self::NotChecked => "Дополнительная проверка SCM для этого компонента не выполнялась.",
            Self::NoObservedRoot => {
                "Не подтверждён принятый корень или ранее наблюдавшийся допустимый обычный EXE с одной жёсткой ссылкой. Обращение к SCM по этой привязке не выполнялось."
            }
            Self::NoExactTerminalLocator => {
                "В проверяемом компоненте не получена поддерживаемая точная конечная привязка к службе. Это не означает отсутствия служб в системе."
            }
            Self::UnsupportedLocator => {
                "Исходная привязка не поддерживается безопасной проверкой. Её содержимое и расположение не показываются."
            }
            Self::LocatorUnavailable => {
                "Не удалось получить подтверждённую точную привязку для обращения к SCM."
            }
            Self::ServiceUnavailable => {
                "Не удалось получить метаданные службы по допустимой точной привязке."
            }
            Self::UnsupportedConfig => {
                "Конфигурация не соответствует допустимой форме проверки. Путь запуска, команда и аргументы не показываются."
            }
            Self::NoMatchingObservedFile => {
                "Не подтверждено совпадение конфигурации службы с ранее наблюдавшимся допустимым файлом."
            }
            Self::Changed => {
                "Регистрация или конфигурация изменилась во время проверки. Результат не принят."
            }
            Self::Limit => "Достигнут установленный предел проверки SCM.",
            Self::ObservedService => {
                "Получены только метаданные конфигурации и выборки состояния точной службы. Сопоставление с ранее наблюдавшимся файлом не доказывает владение службой или идентичность фактически запущенного образа."
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MsiServiceStart {
    Automatic,
    Demand,
    Disabled,
}

impl MsiServiceStart {
    const fn label(self) -> &'static str {
        match self {
            Self::Automatic => "Автоматический (отложенный запуск не проверялся)",
            Self::Demand => "По требованию",
            Self::Disabled => "Отключён",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MsiServiceState {
    Stopped,
    StartPending,
    StopPending,
    Running,
    ContinuePending,
    PausePending,
    Paused,
}

impl MsiServiceState {
    const fn label(self) -> &'static str {
        match self {
            Self::Stopped => "Остановлена",
            Self::StartPending => "Запуск",
            Self::StopPending => "Остановка",
            Self::Running => "Работает",
            Self::ContinuePending => "Возобновление",
            Self::PausePending => "Приостановка",
            Self::Paused => "Приостановлена",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MsiServiceAccount {
    LocalSystem,
    LocalService,
    NetworkService,
    Other,
}

impl MsiServiceAccount {
    const fn label(self) -> &'static str {
        match self {
            Self::LocalSystem => "LocalSystem",
            Self::LocalService => "LocalService",
            Self::NetworkService => "NetworkService",
            Self::Other => "Другая категория (имя не раскрывается)",
        }
    }
}

#[derive(Clone)]
pub struct MsiServiceNodeData {
    /// Actual confirmed SCM key name, not a guessed display label or locator.
    pub name: SharedString,
    pub start: MsiServiceStart,
    pub state: MsiServiceState,
    pub account: MsiServiceAccount,
    pub dependency_count: u32,
    pub arguments_present: bool,
    /// Sanitized existing observation label/size only. Never the binary path,
    /// raw ObjectId, file identity, command, argument data, account or PID.
    pub observed_file: Option<SharedString>,
}

#[derive(Clone)]
pub struct MsiServiceRelationData {
    pub outcome: MsiServiceOutcome,
    pub observed_at: SharedString,
    pub node: Option<MsiServiceNodeData>,
}

/// Actual requested, bounded SCM work, not service enumeration. A task note
/// describes the explicit unavailable anchor capability, not a task result.
pub fn msi_service_coverage_panel(data: Option<&MsiServiceCoverageData>, palette: Palette) -> Div {
    let panel = section("Контексты служб MSI (SCM)", palette)
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child(
            "Только выбранная установка компьютера и её допустимые точные конечные привязки. Общий обход служб, запуск, остановка, изменение конфигурации и удаление не выполняются.",
        )));
    let Some(data) = data else {
        return panel.child(
            TextStyle::Body.apply(
                div()
                    .whitespace_normal()
                    .child("Отчёт не содержит сведений о покрытии этой проверки."),
            ),
        );
    };
    let mut panel = panel.child(
        div()
            .min_w_0()
            .flex()
            .flex_col()
            .gap(Spacing::S4.px())
            .rounded(Radius::Small.px())
            .p(Spacing::S8.px())
            .bg(palette.color(C::SurfaceSubtle))
            .child(
                TextStyle::BodyEmphasis.apply(
                    div()
                        .whitespace_normal()
                        .text_color(palette.color(data.status.color()))
                        .child(data.status.label()),
                ),
            )
            .child(
                TextStyle::Body.apply(
                    div()
                        .whitespace_normal()
                        .child(coverage_reason(data.reason)),
                ),
            ),
    );
    if data.status != EvidenceCoverageStatus::NotRun {
        panel = panel
            .child(fact(
                "Рассмотрено компонентов",
                data.components.to_string(),
                palette,
            ))
            .child(fact(
                "Распознано ссылок на службы (включая неподдерживаемые)",
                data.service_locators.to_string(),
                palette,
            ))
            .child(fact(
                "Допустимых точных привязок",
                data.eligible.to_string(),
                palette,
            ))
            .child(fact(
                "Допущено к проверке SCM (включая повторяющиеся имена)",
                data.locator_attempts.to_string(),
                palette,
            ))
            .child(fact(
                "Принято связей компонент → служба (не число уникальных служб)",
                data.emitted.to_string(),
                palette,
            ))
            .child(fact(
                "Попыток вызовов API SCM",
                data.api_attempts.to_string(),
                palette,
            ))
            .child(fact(
                "Проблем и неподтверждённых проверок",
                data.issues.to_string(),
                palette,
            ));
    }
    if let Some(MsiTaskAnchorAvailability::UnavailableNoExactAnchor) = data.task_anchor {
        panel = panel.child(notice(
            "Задачи планировщика · точная привязка недоступна",
            "Нет подтверждённого точного источника для проверки задач. В этом режиме планировщик задач не запрашивается. Отсутствие результата не означает отсутствия задач.",
            true,
            palette,
        ));
    }
    panel
}

/// Render an actual selected component relation. A service name or other node
/// metadata is shown only when the exact ObservedService outcome has a node.
pub fn msi_service_context_panel(data: Option<&MsiServiceRelationData>, palette: Palette) -> Div {
    let panel = section("Связь компонента со службой SCM", palette);
    let Some(data) = data else {
        return panel.child(TextStyle::Body.apply(div().whitespace_normal().child(
            "Отчёт не содержит сведений об этой связи. Нельзя сделать вывод об отсутствии служб.",
        )));
    };
    let panel = panel.child(fact("Наблюдение связи", data.observed_at.clone(), palette));
    if data.outcome != MsiServiceOutcome::ObservedService {
        return panel.child(notice(
            data.outcome.label(),
            data.outcome.detail(),
            data.outcome != MsiServiceOutcome::NotChecked,
            palette,
        ));
    }
    let Some(node) = &data.node else {
        return panel.child(notice(
            "Запись наблюдения недоступна",
            "Метаданные службы не предоставлены. Связь не подтверждена интерфейсом.",
            true,
            palette,
        ));
    };
    let mut panel = panel
        .child(notice(
            data.outcome.label(),
            data.outcome.detail(),
            false,
            palette,
        ))
        .child(fact(
            "Имя подтверждённой службы SCM",
            node.name.clone(),
            palette,
        ))
        .child(fact(
            "Тип запуска (конфигурация)",
            node.start.label(),
            palette,
        ))
        .child(fact(
            "Состояние при проверке (выборка)",
            node.state.label(),
            palette,
        ))
        .child(fact(
            "Категория учётной записи службы",
            node.account.label(),
            palette,
        ))
        .child(fact(
            "Число зависимостей (метаданные)",
            node.dependency_count.to_string(),
            palette,
        ))
        .child(fact(
            "Аргументы в конфигурации",
            if node.arguments_present {
                "Присутствуют (не раскрываются)"
            } else {
                "Не указаны"
            },
            palette,
        ))
        .child(fact(
            "Защита",
            "Защищённый контекст RustyClear (только чтение)",
            palette,
        ))
        .child(fact(
            "Связь с файловым наблюдением",
            "Сопоставлена с уже наблюдавшимся допустимым файлом",
            palette,
        ));
    if let Some(file) = &node.observed_file {
        panel = panel.child(fact(
            "Метаданные существующего объекта отчёта",
            file.clone(),
            palette,
        ));
    }
    panel.child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child(
        "Состояние относится к сохранённой выборке, а не к непрерывному наблюдению. Путь запуска, сырые аргументы, имя учётной записи, имена зависимостей и PID не предоставляются. На этом экране нет действий запуска, остановки, изменения или очистки службы.",
    )))
}

fn coverage_reason(reason: EvidenceOriginReason) -> &'static str {
    match reason {
        EvidenceOriginReason::Completed => "Проверка выбранных допустимых привязок SCM завершена.",
        EvidenceOriginReason::NoMatchingReference => {
            "Совпадающие точные привязки не получены в проверенной области. Это не означает отсутствия других служб."
        }
        EvidenceOriginReason::NoExactAnchor => {
            "Не подтверждена точная выбранная привязка для проверки SCM."
        }
        EvidenceOriginReason::ScopeUnavailable => {
            "Не удалось подтвердить допустимую область проверки SCM."
        }
        EvidenceOriginReason::ReferenceMismatch => {
            "Проверяемая регистрация не соответствует подтверждённой привязке."
        }
        EvidenceOriginReason::AccessDenied => {
            "Доступ к обязательной части проверки SCM не получен."
        }
        EvidenceOriginReason::Changed => {
            "Регистрация или конфигурация службы изменилась во время проверки."
        }
        EvidenceOriginReason::Limit => "Достигнут установленный предел проверки SCM.",
        EvidenceOriginReason::Unsupported => "Этот способ проверки SCM недоступен в текущей среде.",
        EvidenceOriginReason::Invalidated => {
            "Регистрационная привязка утратила актуальность. Результат не подтверждён."
        }
        EvidenceOriginReason::Cancelled => "Проверка SCM отменена.",
        EvidenceOriginReason::NotRequested => "Дополнительные контексты служб не запрашивались.",
    }
}
