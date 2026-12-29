use gpui::{Div, div, prelude::*};
use rustyclear_ui::{
    assets::IconName,
    components::{ButtonState, ButtonVariant, button},
    theme::{ColorRole, Palette, Spacing, TextStyle, ThemeMode},
};

use crate::{
    app::{Command, Desktop},
    storage_worker::ThemeState,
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
        .child(storage_panel(&desktop.storage, palette))
        .child(
            panel(palette)
                .child(TextStyle::SectionTitle.apply(div().child("О программе")))
                .child(fact("Версия", env!("CARGO_PKG_VERSION"), palette))
                .child(fact("Режим работы", "Без аккаунта и телеметрии", palette))
                .child(fact("Лицензия RustyClear", "MIT", palette)),
        )
}
