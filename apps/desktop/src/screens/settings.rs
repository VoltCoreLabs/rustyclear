use gpui::{Div, div, prelude::*};
use rustyclear_ui::{
    assets::IconName,
    components::{ButtonState, ButtonVariant, button, navigation::SidebarPreference},
    theme::{ColorRole, Palette, Spacing, TextStyle, ThemeMode},
};

use crate::{
    app::{Command, Desktop},
    storage_worker::{ShellState, ThemeState},
    views::control,
};

use super::{banner, fact, page_layout, page_title, panel, storage_panel};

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
