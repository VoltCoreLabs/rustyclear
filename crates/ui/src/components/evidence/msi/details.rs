use gpui::{Div, ParentElement, Styled, div};

use crate::{
    assets::{IconName, IconSize, icon},
    theme::{ColorRole as C, Palette, Radius, Spacing, TextStyle},
};

use super::super::{EvidenceCoverageStatus, fact, notice, section};
use super::{MSI_COMPONENT_CLIENT_LIMIT, MsiComponentDetailsData};

const MSI_CONTEXT_LIMIT: usize = 3;

/// Actual display of scoped Windows Installer associations, never a physical
/// ownership/share assertion and never an action on a registered component.
pub fn msi_component_details(data: &MsiComponentDetailsData, palette: Palette) -> Div {
    let row = &data.row;
    let mut panel = section("Сведения о компоненте MSI", palette)
        .child(fact("Код компонента", row.title.clone(), palette))
        .child(fact("Наблюдение", data.observed_at.clone(), palette))
        .child(notice(
            "Зарегистрированные связи, не доказательство владения",
            "Windows Installer сообщает о зарегистрированных клиентах компонента. Эти связи не доказывают, что клиенты используют один физический файл, и не разрешают удаление, карантин или оценку освобождаемого места.",
            true,
            palette,
        ))
        .child(fact("Проверка ключевого пути", row.key_path.label(), palette))
        .child(fact(
            "Связь с файлом текущего отчёта",
            if row.file_linked { "Сопоставлен с наблюдавшимся файлом" } else { "Не установлена" },
            palette,
        ))
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child(
            "Даже сопоставленный файл не доказывает физического совместного использования всеми зарегистрированными клиентами. Путь ключевого объекта и идентификаторы неизвестных клиентов не показываются.",
        )))
        .child(fact("Регистрации выбранного приложения", row.selected_clients.to_string(), palette))
        .child(fact("Другие известные регистрации клиентов", row.known_clients.to_string(), palette))
        .child(fact("Неизвестные регистрации клиентов", row.unknown_clients.to_string(), palette));
    if row.partial || row.unknown_clients > 0 {
        panel = panel.child(notice(
            "Сведения о клиентах ограничены",
            "Неизвестные клиенты отражаются только счётчиком. Неполные результаты или отсутствие известных других клиентов не подтверждают исключительную принадлежность.",
            true,
            palette,
        ));
    }
    panel
        .child(client_coverage(data, palette))
        .child(client_rows(data, palette))
}

fn client_coverage(data: &MsiComponentDetailsData, palette: Palette) -> Div {
    let panel = section("Клиенты по контекстам", palette);
    if data.coverage.is_empty() {
        return panel.child(notice(
            "Покрытие не получено",
            "Нельзя сделать вывод об отсутствии зарегистрированных клиентов.",
            true,
            palette,
        ));
    }
    let panel = panel.children(data.coverage.iter().take(MSI_CONTEXT_LIMIT).map(|coverage| {
        let line = div()
            .min_w_0()
            .flex()
            .flex_col()
            .gap(Spacing::S4.px())
            .rounded(Radius::Small.px())
            .p(Spacing::S8.px())
            .bg(palette.color(C::SurfaceSubtle))
            .child(TextStyle::BodyEmphasis.apply(div().whitespace_normal().child(coverage.context.label())))
            .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(coverage.status.color())).child(coverage.status.label())));
        if coverage.status == EvidenceCoverageStatus::NotRun {
            line
        } else {
            line.child(TextStyle::Caption.apply(div().whitespace_normal().child(format!(
                "Просмотрено: {} · выбранный клиент: {} · другие известные: {} · неизвестные: {} · проблем: {}",
                coverage.observed, coverage.selected, coverage.known, coverage.unknown, coverage.issues,
            ))))
        }
    }));
    if data.coverage.len() > MSI_CONTEXT_LIMIT {
        panel.child(notice(
            "Контексты показаны частично",
            format!(
                "Показано {} из {} контекстов.",
                MSI_CONTEXT_LIMIT,
                data.coverage.len()
            ),
            true,
            palette,
        ))
    } else {
        panel
    }
}

fn client_rows(data: &MsiComponentDetailsData, palette: Palette) -> Div {
    let panel = section("Известные зарегистрированные клиенты", palette)
        .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child(
            "Отображаются только сопоставленные локальные приложения и их контексты. Это регистрации клиентов, не уникальное число физических владельцев.",
        )));
    if data.clients.is_empty() {
        return panel.child(notice(
            "Известные клиенты не получены",
            "Неизвестные или непроверенные регистрации не заменяются вымышленными именами.",
            true,
            palette,
        ));
    }
    let panel = panel.children(data.clients.iter().take(MSI_COMPONENT_CLIENT_LIMIT).map(
        |client| {
            div()
                .min_w_0()
                .flex()
                .items_start()
                .gap(Spacing::S8.px())
                .rounded(Radius::Small.px())
                .p(Spacing::S8.px())
                .bg(palette.color(C::SurfaceSubtle))
                .child(icon(
                    IconName::Package,
                    IconSize::Small,
                    palette.color(C::TextSecondary),
                ))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .flex_col()
                        .gap(Spacing::S4.px())
                        .child(
                            TextStyle::BodyEmphasis
                                .apply(div().whitespace_normal().child(client.application.clone())),
                        )
                        .child(
                            TextStyle::Caption.apply(
                                div()
                                    .whitespace_normal()
                                    .text_color(palette.color(C::TextSecondary))
                                    .child(client.context.label()),
                            ),
                        )
                        .child(TextStyle::Caption.apply(div().whitespace_normal().child(
                            if client.selected {
                                "Выбранное приложение"
                            } else {
                                "Другой известный зарегистрированный клиент"
                            },
                        ))),
                )
        },
    ));
    if data.clients.len() > MSI_COMPONENT_CLIENT_LIMIT {
        panel.child(notice(
            "Клиенты показаны частично",
            format!(
                "Показано {} из {} известных регистраций.",
                MSI_COMPONENT_CLIENT_LIMIT,
                data.clients.len()
            ),
            true,
            palette,
        ))
    } else {
        panel
    }
}
