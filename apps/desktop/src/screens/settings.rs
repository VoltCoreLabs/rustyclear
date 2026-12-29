use gpui::{Div, div, prelude::*};
use rustyclear_ui::{
    assets::IconName,
    components::{
        ButtonState, ButtonVariant, button,
        helper_diagnostics::{
            HelperDiagnosticsData, HelperDiagnosticsState, HelperInstallationStatus,
            HelperLaunchStatus, HelperReleaseStatus, helper_diagnostics_panel,
        },
        navigation::SidebarPreference,
    },
    theme::{ColorRole, Palette, Spacing, TextStyle, ThemeMode},
};

use crate::{
    app::{Command, Desktop},
    helper_diagnostics::HelperDiagnosticContent,
    storage_worker::{ShellState, ThemeState},
    views::control,
};

use super::{banner, fact, page_layout, page_title, panel, storage_panel};
use rustyclear_windows::helper::{
    HelperError, ProtectedInstallationStatus, ProtectedLaunchStatus, ProtectedReleaseStatus,
};

pub(crate) fn settings(desktop: &Desktop, palette: Palette, cx: &Context<Desktop>) -> Div {
    let themes = [
        ("system-theme", "Системная", ThemeMode::System),
        ("light-theme", "Светлая", ThemeMode::Light),
        ("dark-theme", "Тёмная", ThemeMode::Dark),
    ];
    let current = match desktop.theme {
        ThemeMode::System => "Системная",
        ThemeMode::Light => "Светлая",
        ThemeMode::Dark => "Тёмная",
    };
    let feedback = match &desktop.storage.theme {
        ThemeState::Loading => {
            div().child("Загружаем сохранённую тему. Вы можете выбрать её сейчас.")
        }
        ThemeState::Pending => div().child("Тема применена. Сохраняем выбор в локальной базе."),
        ThemeState::Saved => div().child("Выбор темы сохранён в локальной базе."),
        ThemeState::Error(error) => banner(
            "Выбор темы не подтверждён хранилищем",
            format!(
                "{error} Текущая тема действует в этом окне. Выберите её ещё раз для повторной попытки."
            ),
            IconName::Warning,
            ColorRole::Warning,
            ColorRole::WarningSoft,
            palette,
        ),
    };
    page_layout()
        .child(page_title(
            "Настройки",
            "Внешний вид и локальный режим.",
            palette,
        ))
        .child(
            panel(palette)
                .child(TextStyle::SectionTitle.apply(div().child("Внешний вид")))
                .child(div().flex().flex_wrap().gap(Spacing::S8.px()).children(
                    themes.into_iter().zip(&desktop.theme_focus).map(
                        |((id, label, mode), focus)| {
                            control(
                                button(
                                    id,
                                    label,
                                    if desktop.theme == mode {
                                        ButtonVariant::Primary
                                    } else {
                                        ButtonVariant::Secondary
                                    },
                                    ButtonState::Enabled,
                                    palette,
                                ),
                                focus,
                                Command::SetTheme(mode),
                                cx,
                            )
                        },
                    ),
                ))
                .child(fact("Текущая тема", current, palette))
                .child(TextStyle::Body.apply(feedback)),
        )
        .child(shell_settings(desktop, palette, cx))
        .child(helper_settings(desktop, palette, cx))
        .child(panel(palette)
            .child(TextStyle::SectionTitle.apply(div().child("Локальные правила")))
            .child(TextStyle::Body.apply(div().whitespace_normal().child("История неизменяемых локальных правил ручной проверки и исключения. Здесь можно прочитать и выключить активное правило; создать или активировать его можно только из точного текущего наблюдения.")))
            .child({
                let enabled=!desktop.rules.busy()&&!desktop.evidence.busy();
                let open=button("settings-local-rules","Открыть локальные правила",ButtonVariant::Secondary,if enabled{ButtonState::Enabled}else{ButtonState::Disabled},palette);
                if enabled{control(open,&desktop.settings_rules_focus,Command::OpenRulesSettings,cx)}else{open}
            }))
        .child(panel(palette)
            .child(TextStyle::SectionTitle.apply(div().child("Карантин")))
            .child(TextStyle::Body.apply(div().whitespace_normal().child("Срок и квота относятся только к будущим резервным копиям. Изменение настроек не удаляет файлы или прежние записи.")))
            .child(control(button("settings-quarantine","Открыть политику и каталог карантина",ButtonVariant::Secondary,ButtonState::Enabled,palette),&desktop.settings_quarantine_focus,Command::Open(crate::app::Page::Quarantine),cx)))
        .child(storage_panel(&desktop.storage, palette))
        .child(
            panel(palette)
                .child(TextStyle::SectionTitle.apply(div().child("О программе")))
                .child(fact("Версия", env!("CARGO_PKG_VERSION"), palette))
                .child(fact("Режим работы", "Без аккаунта и телеметрии", palette))
                .child(fact("Лицензия RustyClear", "MIT", palette)),
        )
}

fn shell_settings(desktop: &Desktop, palette: Palette, cx: &Context<Desktop>) -> Div {
    let choices = [
        ("sidebar-auto", "Автоматически", SidebarPreference::Auto),
        ("sidebar-wide", "Широкое меню", SidebarPreference::Wide),
        (
            "sidebar-compact",
            "Компактное меню",
            SidebarPreference::Compact,
        ),
    ];
    let selected = match desktop.sidebar_preference {
        SidebarPreference::Auto => "Автоматически",
        SidebarPreference::Wide => "Широкое меню",
        SidebarPreference::Compact => "Компактное меню",
    };
    let feedback = if desktop.shell.dirty() && !desktop.shell.known {
        "Изменения действуют в текущем сеансе. Сохранение возможно после чтения исходных настроек."
            .to_owned()
    } else if desktop.shell.dirty() {
        "Изменения применены; ждём окончания изменения окна перед сохранением.".to_owned()
    } else {
        match &desktop.storage.shell {
            ShellState::Loading => {
                "Загружаем настройки. Поздний ответ не переместит уже открытое окно.".to_owned()
            }
            ShellState::Pending => "Сохраняем последнее размещение и вид меню.".to_owned(),
            ShellState::Saved => {
                "Настройки окна и меню сохранены или загружены из локального хранилища.".to_owned()
            }
            ShellState::Error(error) => {
                format!("Не удалось подтвердить настройки окна и меню: {error}. Можно повторить.")
            }
        }
    };
    panel(palette)
        .child(TextStyle::SectionTitle.apply(div().child("Окно и навигация")))
        .child(div().flex().flex_wrap().gap(Spacing::S8.px()).children(choices.into_iter().zip(&desktop.sidebar_preference_focus).map(|((id,label,choice),focus)| {
            control(button(id,label,if desktop.sidebar_preference == choice { ButtonVariant::Primary } else { ButtonVariant::Secondary },ButtonState::Enabled,palette),focus,Command::SetSidebarPreference(choice),cx)
        })))
        .child(fact("Режим меню", selected, palette))
        .child(TextStyle::Caption.apply(div().text_color(palette.color(ColorRole::TextSecondary)).child("Автоматический режим предлагает компактное меню при ширине менее 1120. Явный выбор остаётся активным при изменении размера. Состояние групп сохраняется отдельно.")))
        .child(TextStyle::Body.apply(div().child(desktop.shell.restore_feedback)))
        .when(desktop.shell.capture_failed, |this| this.child(banner("Размеры окна не подтверждены", "Сведения о предыдущем нормальном размещении не заменены. Свёрнутое или развёрнутое на весь экран окно не заменяет их.", IconName::Warning, ColorRole::Warning, ColorRole::WarningSoft,palette)))
        .child(TextStyle::Body.apply(div().child(feedback)))
        .when(matches!(desktop.storage.shell, ShellState::Error(_)), |this| {
            this.child(control(button("retry-shell-save","Повторить сохранение / загрузку",ButtonVariant::Secondary,ButtonState::Enabled,palette),&desktop.shell_retry_focus,Command::RetryShellSave,cx))
        })
}

fn helper_settings(desktop: &Desktop, palette: Palette, cx: &Context<Desktop>) -> Div {
    let diagnostics = &desktop.helper_diagnostics;
    let enabled = desktop.native_scan_available() && !diagnostics.busy();
    let check = button(
        "check-protected-helper",
        if matches!(diagnostics.content, HelperDiagnosticContent::Idle) {
            "Проверить установку помощника"
        } else {
            "Проверить повторно"
        },
        ButtonVariant::Primary,
        if diagnostics.loading() {
            ButtonState::Loading
        } else if enabled {
            ButtonState::Enabled
        } else {
            ButtonState::Disabled
        },
        palette,
    );
    let check = if enabled {
        control(
            check,
            &desktop.helper_check_focus,
            Command::CheckProtectedHelper(diagnostics.generation()),
            cx,
        )
    } else if diagnostics.loading() {
        check
            .track_focus(&desktop.helper_check_focus)
            .tab_stop(true)
    } else {
        check
    };
    let projected = match &diagnostics.content {
        HelperDiagnosticContent::Ready(report) => Some(HelperDiagnosticsData {
            installation: match report.installation {
                ProtectedInstallationStatus::Missing => HelperInstallationStatus::Missing,
                ProtectedInstallationStatus::UnsafePath => HelperInstallationStatus::UnsafePath,
                ProtectedInstallationStatus::UnsafeAcl => HelperInstallationStatus::UnsafeAcl,
                ProtectedInstallationStatus::InvalidImage => HelperInstallationStatus::InvalidImage,
                ProtectedInstallationStatus::PhysicalChecksPassed => {
                    HelperInstallationStatus::PhysicalChecksPassed
                }
            },
            release: match report.release {
                ProtectedReleaseStatus::SigningIdentityUnavailable => {
                    HelperReleaseStatus::SigningIdentityUnavailable
                }
                ProtectedReleaseStatus::NotChecked => HelperReleaseStatus::NotChecked,
                ProtectedReleaseStatus::ArtifactMismatch => HelperReleaseStatus::ArtifactMismatch,
                ProtectedReleaseStatus::SignatureUnverified => {
                    HelperReleaseStatus::SignatureUnverified
                }
                ProtectedReleaseStatus::OfflineReleaseVerified => {
                    HelperReleaseStatus::OfflineReleaseVerified
                }
            },
            launch: match report.launch {
                ProtectedLaunchStatus::LaunchQualificationUnavailable => {
                    HelperLaunchStatus::LaunchQualificationUnavailable
                }
            },
        }),
        _ => None,
    };
    let state = match &diagnostics.content {
        HelperDiagnosticContent::Idle => HelperDiagnosticsState::Idle,
        HelperDiagnosticContent::Loading => HelperDiagnosticsState::Loading,
        HelperDiagnosticContent::Cancelled => HelperDiagnosticsState::Cancelled,
        HelperDiagnosticContent::Ready(_) => projected
            .as_ref()
            .map_or(HelperDiagnosticsState::Error, HelperDiagnosticsState::Ready),
        HelperDiagnosticContent::Error(HelperError::Unsupported) => {
            HelperDiagnosticsState::Unsupported
        }
        HelperDiagnosticContent::Error(_) => HelperDiagnosticsState::Error,
    };
    let mut section = div()
        .flex()
        .flex_col()
        .gap(Spacing::S8.px())
        .child(helper_diagnostics_panel(state, palette))
        .child(
            div()
                .flex()
                .flex_wrap()
                .gap(Spacing::S8.px())
                .child(check)
                .when(diagnostics.loading(), |this| {
                    this.child(control(
                        button(
                            "cancel-protected-helper",
                            "Отменить",
                            ButtonVariant::Secondary,
                            ButtonState::Enabled,
                            palette,
                        ),
                        &desktop.helper_cancel_focus,
                        Command::CancelProtectedHelper(diagnostics.generation()),
                        cx,
                    ))
                }),
        );
    if diagnostics.busy() && !diagnostics.loading() {
        section = section.child(TextStyle::Caption.apply(div().text_color(palette.color(ColorRole::TextSecondary)).child("Отмена запрошена; текущий нативный вызов может завершиться. Его результат не будет показан. Следующая проверка доступна после завершения.")));
    }
    if !desktop.native_scan_available() {
        section = section.child(
            TextStyle::Caption.apply(
                div()
                    .text_color(palette.color(ColorRole::TextSecondary))
                    .child("В синтетической проверке чтение установленного помощника отключено."),
            ),
        );
    }
    if let HelperDiagnosticContent::Error(error) = &diagnostics.content {
        let feedback = match error {
            HelperError::Native { hresult, .. } => format!(
                "Нативная проверка не завершена: HRESULT 0x{:08X}.",
                *hresult as u32
            ),
            HelperError::Timeout => {
                "Время выполнения проверки истекло; квалификация не подтверждена.".to_owned()
            }
            HelperError::ScopeMismatch => {
                "Контекст текущего приложения не подтверждён; проверка остановлена.".to_owned()
            }
            HelperError::Unsupported => {
                "Эта среда не поддерживает проверку защищённой установки.".to_owned()
            }
            _ => "Нативные сведения не подтверждены; квалификация недоступна.".to_owned(),
        };
        section = section.child(
            TextStyle::Caption.apply(
                div()
                    .text_color(palette.color(ColorRole::TextSecondary))
                    .child(feedback),
            ),
        );
    }
    section
}
