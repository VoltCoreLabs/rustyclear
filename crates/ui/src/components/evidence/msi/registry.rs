//! Read-only context for exact, allowed MSI Shared registry-key observations.
//! Unsupported locators and value data are deliberately absent from this DTO.

use gpui::{Div, ParentElement, SharedString, Styled, div};

use crate::theme::{ColorRole as C, Palette, Radius, Spacing, TextStyle};

use super::super::{EvidenceCoverageStatus, EvidenceOriginReason, fact, notice, section};

#[derive(Clone, Copy)]
pub struct MsiRegistryCoverageData {
    pub status: EvidenceCoverageStatus,
    pub reason: EvidenceOriginReason,
    pub components: u32,
    pub registry_locators: u32,
    pub eligible: u32,
    pub emitted: u32,
    pub metadata_attempts: u32,
    pub issues: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MsiRegistryOutcome {
    NotChecked,
    NoLocalRegistryLocator,
    AmbiguousValue,
    UnsupportedHiveView,
    UnapprovedKey,
    LocatorUnavailable,
    KeyUnavailable,
    KeyChanged,
    ObservedKey,
}

impl MsiRegistryOutcome {
    pub(super) const fn label(self) -> &'static str {
        match self {
            Self::NotChecked => "Не проверялся",
            Self::NoLocalRegistryLocator => "Нет локальной привязки",
            Self::AmbiguousValue => "Неоднозначная ссылка",
            Self::UnsupportedHiveView => "Недопустимый hive/view",
            Self::UnapprovedKey => "Ключ вне разрешённой области",
            Self::LocatorUnavailable => "Привязка недоступна",
            Self::KeyUnavailable => "Ключ недоступен",
            Self::KeyChanged => "Ключ изменился",
            Self::ObservedKey => "Метаданные ключа получены",
        }
    }

    pub(super) const fn role(self) -> C {
        match self {
            Self::NotChecked => C::TextSecondary,
            Self::ObservedKey => C::Info,
            _ => C::Warning,
        }
    }

    const fn detail(self) -> &'static str {
        match self {
            Self::NotChecked => {
                "Дополнительная проверка контекста реестра для этого компонента не выполнялась."
            }
            Self::NoLocalRegistryLocator => {
                "Не получена точная локальная регистрационная привязка. Это не означает отсутствия других связей с реестром."
            }
            Self::AmbiguousValue => {
                "Привязка неоднозначна или может обозначать отдельное значение. Значения и их содержимое не читаются."
            }
            Self::UnsupportedHiveView => {
                "Область или представление реестра не поддерживается безопасной проверкой. Неподдерживаемое расположение не показывается."
            }
            Self::UnapprovedKey => {
                "Ключ не соответствует разрешённым точным областям этого режима. Расположение не показывается."
            }
            Self::LocatorUnavailable => {
                "Не удалось получить подтверждённую локальную привязку для проверки ключа."
            }
            Self::KeyUnavailable => {
                "Не удалось подтвердить метаданные допустимого ключа. Содержимое ключа не исследовалось."
            }
            Self::KeyChanged => {
                "Ключ изменился во время проверки. Наблюдение не подтверждено и не отображается как результат."
            }
            Self::ObservedKey => {
                "Получены только метаданные допустимого точного ключа. Связь с MSI-компонентом не является доказательством его исключительной принадлежности."
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MsiRegistryOrigin {
    OwnSoftwareKey,
    MachineAppPathsKey,
    MachineTypeLibKey,
}

impl MsiRegistryOrigin {
    const fn label(self) -> &'static str {
        match self {
            Self::OwnSoftwareKey => "Текущий пользователь · Software",
            Self::MachineAppPathsKey => "Компьютер · App Paths",
            Self::MachineTypeLibKey => "Компьютер · TypeLib",
        }
    }

    const fn protection(self) -> &'static str {
        match self {
            Self::OwnSoftwareKey => "Защита не проверена (неизвестно)",
            Self::MachineAppPathsKey | Self::MachineTypeLibKey => {
                "Защищённый контекст RustyClear (только чтение)"
            }
        }
    }
}

#[derive(Clone)]
pub struct MsiRegistryKeyData {
    pub origin: MsiRegistryOrigin,
    /// Sanitized confirmed allowed key only. Never an unsupported locator,
    /// user SID, value name/content, default value, handler or command.
    pub location: SharedString,
    pub last_write: SharedString,
    pub subkeys: u32,
    pub values: u32,
    pub existing_object: bool,
}

#[derive(Clone)]
pub struct MsiRegistryRelationData {
    pub outcome: MsiRegistryOutcome,
    pub observed_at: SharedString,
    pub node: Option<MsiRegistryKeyData>,
}

/// Actual registered-key coverage, not an enumeration of all registry values,
/// classes, handlers or executable objects.
pub fn msi_registry_coverage_panel(
    data: Option<&MsiRegistryCoverageData>,
    palette: Palette,
) -> Div {
    let panel = section("Контексты ключей реестра MSI", palette)
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child(
            "Только точные разрешённые ключи в общем представлении реестра: Software текущего пользователя, App Paths и TypeLib компьютера. Метаданные не являются ни обходом ветвей, ни проверкой значений или разрешением на изменение.",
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
    let panel = panel.child(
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
    if data.status == EvidenceCoverageStatus::NotRun {
        return panel;
    }
    panel
        .child(fact(
            "Рассмотрено компонентов",
            data.components.to_string(),
            palette,
        ))
        .child(fact(
            "Получено регистрационных привязок",
            data.registry_locators.to_string(),
            palette,
        ))
        .child(fact(
            "Допустимых точных привязок",
            data.eligible.to_string(),
            palette,
        ))
        .child(fact(
            "Принято наблюдений",
            data.emitted.to_string(),
            palette,
        ))
        .child(fact(
            "Попыток чтения метаданных",
            data.metadata_attempts.to_string(),
            palette,
        ))
        .child(fact("Проблем", data.issues.to_string(), palette))
}

/// Selected component's actual relation. A path is rendered only for an
/// ObservedKey with a real node, even if an inconsistent caller supplies data
/// for an unavailable/unsupported/changed outcome.
pub fn msi_registry_context_panel(data: Option<&MsiRegistryRelationData>, palette: Palette) -> Div {
    let panel = section("Связь компонента с ключом реестра", palette);
    let Some(data) = data else {
        return panel.child(TextStyle::Body.apply(div().whitespace_normal().child(
            "Отчёт не содержит сведений об этой связи. Нельзя сделать вывод об отсутствии ключей реестра.",
        )));
    };
    let panel = panel.child(fact("Наблюдение", data.observed_at.clone(), palette));
    if data.outcome != MsiRegistryOutcome::ObservedKey {
        return panel.child(notice(
            data.outcome.label(),
            data.outcome.detail(),
            data.outcome != MsiRegistryOutcome::NotChecked,
            palette,
        ));
    }
    let Some(node) = &data.node else {
        return panel.child(notice(
            "Запись наблюдения недоступна",
            "Метаданные ключа не предоставлены. Расположение и связь не подтверждены интерфейсом.",
            true,
            palette,
        ));
    };
    panel
        .child(notice(data.outcome.label(), data.outcome.detail(), false, palette))
        .child(fact("Источник", node.origin.label(), palette))
        .child(fact("Подтверждённый ключ", node.location.clone(), palette))
        .child(fact("Представление реестра", "Общее (Shared), не признак общей принадлежности", palette))
        .child(fact("Контекст защиты", node.origin.protection(), palette))
        .child(fact("Последнее изменение", node.last_write.clone(), palette))
        .child(fact("Число подразделов (метаданные ключа)", node.subkeys.to_string(), palette))
        .child(fact("Число значений (метаданные ключа)", node.values.to_string(), palette))
        .child(fact(
            "Связь с объектом текущего отчёта",
            if node.existing_object { "Сопоставлена с уже наблюдавшейся записью" } else { "Не установлена" },
            palette,
        ))
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child(
            "Подразделы и значения не перечислялись. Их имена, данные, значение по умолчанию, обработчики и содержимое библиотеки типов не предоставляются. Наблюдение не создаёт кандидата очистки, резервную копию или право изменить ключ.",
        )))
}

fn coverage_reason(reason: EvidenceOriginReason) -> &'static str {
    match reason {
        EvidenceOriginReason::Completed => "Проверка разрешённых точных ключей завершена.",
        EvidenceOriginReason::NoMatchingReference => {
            "Совпадающие точные привязки не получены в проверенной области. Это не означает отсутствия других ключей."
        }
        EvidenceOriginReason::NoExactAnchor => {
            "Точная исходная регистрация MSI не подтверждена для проверки ключей."
        }
        EvidenceOriginReason::ScopeUnavailable => {
            "Не удалось подтвердить допустимую область реестра."
        }
        EvidenceOriginReason::ReferenceMismatch => {
            "Регистрационная привязка не соответствует подтверждённому контексту."
        }
        EvidenceOriginReason::AccessDenied => {
            "Доступ к обязательной части проверки метаданных не получен."
        }
        EvidenceOriginReason::Changed => {
            "Сведения о ключе или регистрации изменились во время проверки."
        }
        EvidenceOriginReason::Limit => "Достигнут установленный предел проверки метаданных.",
        EvidenceOriginReason::Unsupported => "Проверка этих контекстов недоступна в текущей среде.",
        EvidenceOriginReason::Invalidated => {
            "Регистрационная привязка утратила актуальность. Результат не подтверждён."
        }
        EvidenceOriginReason::Cancelled => "Проверка метаданных MSI отменена.",
        EvidenceOriginReason::NotRequested => "Дополнительные контексты ключей не запрашивались.",
    }
}
