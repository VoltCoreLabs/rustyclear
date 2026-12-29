use gpui::{Div, div, prelude::*};
use rustyclear_ui::{
    components::{ButtonState, ButtonVariant, button},
    theme::{ColorRole, Palette, Spacing, TextStyle, ThemeMode},
};

use crate::{
    app::{Command, Desktop},
    views::control,
};

use super::{fact, page_layout, page_title, panel};
pub(crate) fn settings(desktop: &Desktop, palette: Palette, cx: &Context<Desktop>) -> Div {
    let themes = [
        ("system-theme", "Системная", ThemeMode::System),
        ("light-theme", "Светлая", ThemeMode::Light),
        ("dark-theme", "Тёмная", ThemeMode::Dark),
    ];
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
                            let selected = desktop.theme == mode;
                            let label = if selected {
                                format!("{label} · выбрана")
                            } else {
                                label.to_owned()
                            };
                            control(
                                button(
                                    id,
                                    label,
                                    if selected {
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
                .child(
                    TextStyle::Body.apply(
                        div()
                            .text_color(palette.color(ColorRole::TextSecondary))
                            .child(
                                "Изменения применяются сразу и действуют до выхода из приложения.",
                            ),
                    ),
                ),
        )
        .child(
            panel(palette)
                .child(TextStyle::SectionTitle.apply(div().child("О программе")))
                .child(fact("Версия", env!("CARGO_PKG_VERSION"), palette))
                .child(fact("Режим работы", "Без аккаунта и телеметрии", palette))
                .child(fact("Лицензия RustyClear", "MIT", palette)),
        )
}
