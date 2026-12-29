use gpui::{Div, ParentElement, SharedString, Styled, div};

use crate::theme::{ColorRole as C, Palette, Radius, Spacing, TextStyle};

use super::{
    LOCAL_RULE_CHANGE_PAGE_LIMIT, LOCAL_RULE_REVISION_LIMIT, LocalRuleChangeData,
    LocalRuleRevisionData, fact, notice, section,
};

/// Review of an actual proposed or already recorded immutable definition.
/// No path/command entry or save/activate/rollback action lives here; the owning
/// screen controls the reviewed action and its exact current evidence binding.
pub fn local_rule_review_panel(data: &LocalRuleRevisionData, palette: Palette) -> Div {
    let anchor = &data.anchor;
    let requirements = data.requirements;
    section("Просматриваемая версия правила", palette)
        .child(notice(
            "Локальное декларативное правило",
            "Правило может только добавить исключение или требование ручной проверки. Оно не расширяет область чтения, не доказывает принадлежность, не отменяет защиту и не разрешает очистку. Сохранение, активация или возврат версии выполняются только отдельным действием.",
            true,
            palette,
        ))
        .child(fact("Версия", data.revision.to_string(), palette))
        .child(fact("Время версии", data.created_at.clone(), palette))
        .child(fact("Эффект", data.effect.label(), palette))
        .child(TextStyle::Body.apply(div().whitespace_normal().child(data.effect.detail())))
        .child(
            section("Точная наблюдавшаяся привязка", palette)
                .child(fact("Приложение", anchor.application.clone(), palette))
                .child(fact("Область", anchor.scope.clone(), palette))
                .child(fact("Тип объекта", anchor.kind.clone(), palette))
                .child(fact("Расположение наблюдения", anchor.location.clone(), palette))
                .child(fact("Подтверждённые признаки", anchor.proof.clone(), palette))
                .child(fact("Происхождение привязки", anchor.captured.clone(), palette))
                .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child(
                    "Привязка взята из уже наблюдавшегося объекта. Это не произвольный путь, шаблон, команда или внешний набор правил.",
                ))),
        )
        .child(
            section("Дополнительные условия совпадения", palette)
                .child(requirement("Полное покрытие выбранного источника", requirements.complete_source, palette))
                .child(requirement("Одна жёсткая ссылка файла", requirements.single_link, palette))
                .child(requirement("Нет других наблюдавшихся владельцев", requirements.no_other_observed_owner, palette))
                .child(TextStyle::Caption.apply(div().whitespace_normal().text_color(palette.color(C::TextSecondary)).child(
                    "Отсутствие дополнительного условия не отменяет обязательные проверки безопасности. Отсутствие других наблюдавшихся владельцев не подтверждает исключительную принадлежность.",
                ))),
        )
}

fn requirement(label: &'static str, required: bool, palette: Palette) -> Div {
    div()
        .min_w_0()
        .flex()
        .flex_col()
        .gap(Spacing::S4.px())
        .rounded(Radius::Small.px())
        .bg(palette.color(C::SurfaceSubtle))
        .p(Spacing::S8.px())
        .child(TextStyle::BodyEmphasis.apply(div().whitespace_normal().child(label)))
        .child(
            TextStyle::Caption.apply(
                div()
                    .whitespace_normal()
                    .text_color(palette.color(if required { C::Info } else { C::TextSecondary }))
                    .child(if required {
                        "Требуется правилом"
                    } else {
                        "Не является дополнительным условием правила"
                    }),
            ),
        )
}

fn active_label(revision: Option<u32>) -> SharedString {
    revision.map_or_else(
        || "Неактивно".into(),
        |number| format!("Версия {number}").into(),
    )
}

/// Actual immutable recorded versions and actual change records. The owner
/// selects a particular revision and owns the explicit reviewed action; none of
/// these historical cards are clickable or imply current authority.
pub fn local_rule_history_panel(
    revisions: &[LocalRuleRevisionData],
    changes: &[LocalRuleChangeData],
    changes_truncated: bool,
    active_revision: Option<u32>,
    palette: Palette,
) -> Div {
    let mut revision_panel = section("Неизменяемые версии", palette).child(fact(
        "Активная версия",
        active_label(active_revision),
        palette,
    ));
    if revisions.is_empty() {
        revision_panel = revision_panel.child(
            TextStyle::Body.apply(
                div()
                    .whitespace_normal()
                    .child("Сохранённые версии не получены."),
            ),
        );
    } else {
        revision_panel =
            revision_panel.children(revisions.iter().take(LOCAL_RULE_REVISION_LIMIT).map(|row| {
                let active = active_revision == Some(row.revision);
                div()
                    .min_w_0()
                    .flex()
                    .flex_col()
                    .gap(Spacing::S4.px())
                    .rounded(Radius::Small.px())
                    .p(Spacing::S8.px())
                    .bg(palette.color(C::SurfaceSubtle))
                    .child(
                        TextStyle::BodyEmphasis.apply(div().whitespace_normal().child(format!(
                            "Версия {}{}",
                            row.revision,
                            if active { " · Активная" } else { "" }
                        ))),
                    )
                    .child(
                        TextStyle::Body.apply(div().whitespace_normal().child(row.effect.label())),
                    )
                    .child(
                        TextStyle::Caption.apply(
                            div()
                                .whitespace_normal()
                                .text_color(palette.color(C::TextSecondary))
                                .child(row.created_at.clone()),
                        ),
                    )
            }));
        if revisions.len() > LOCAL_RULE_REVISION_LIMIT {
            revision_panel = revision_panel.child(notice(
                "Версии показаны частично",
                format!(
                    "Показано {} из {} версий.",
                    LOCAL_RULE_REVISION_LIMIT,
                    revisions.len()
                ),
                true,
                palette,
            ));
        }
    }

    let mut change_panel = section("История изменений правила", palette);
    if changes.is_empty() {
        change_panel = change_panel.child(
            TextStyle::Body.apply(
                div()
                    .whitespace_normal()
                    .child("Записи об изменениях не получены."),
            ),
        );
    } else {
        change_panel = change_panel.children(
            changes
                .iter()
                .take(LOCAL_RULE_CHANGE_PAGE_LIMIT)
                .map(|row| {
                    div()
                        .min_w_0()
                        .flex()
                        .flex_col()
                        .gap(Spacing::S4.px())
                        .rounded(Radius::Small.px())
                        .p(Spacing::S8.px())
                        .bg(palette.color(C::SurfaceSubtle))
                        .child(TextStyle::BodyEmphasis.apply(
                            div().whitespace_normal().child(format!(
                                "{} · Версия {}",
                                row.kind.label(),
                                row.revision
                            )),
                        ))
                        .child(
                            TextStyle::Caption.apply(
                                div()
                                    .whitespace_normal()
                                    .text_color(palette.color(C::TextSecondary))
                                    .child(row.when.clone()),
                            ),
                        )
                        .child(fact(
                            "До изменения",
                            active_label(row.prior_active),
                            palette,
                        ))
                        .child(fact(
                            "После изменения",
                            active_label(row.new_active),
                            palette,
                        ))
                }),
        );
    }
    if changes_truncated || changes.len() > LOCAL_RULE_CHANGE_PAGE_LIMIT {
        change_panel = change_panel.child(notice(
            "История отображена частично",
            format!(
                "Показано записей: {}. Не все изменения входят в текущую страницу.",
                changes.len().min(LOCAL_RULE_CHANGE_PAGE_LIMIT)
            ),
            true,
            palette,
        ));
    }
    div()
        .min_w_0()
        .flex()
        .flex_col()
        .gap(Spacing::S12.px())
        .child(revision_panel)
        .child(change_panel)
}
